#!/usr/bin/env python3
"""Repeat local workloads and optionally alternate two server builds."""

from __future__ import annotations

import argparse
from collections import defaultdict
from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import signal
import statistics
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
RECORD_TYPES = {
    "UDP_RESULT", "UDP_LATENCY_RESULT", "UDP_LOAD_LATENCY_RESULT", "LOAD_RESULT", "TCP_DOWNLOAD_RESULT",
    "DIRECT_TCP_DOWNLOAD_RESULT", "TCP_DOWNLOAD_SUMMARY", "SERVER_RESOURCE_RESULT", "BENCH_RESULT",
    "H2_LOAD_RESULT", "H3_MIXED_RESULT", "HTTPS_DOWNLOAD_RESULT", "LOAD_SETUP_RESULT",
}
RECORD_CATEGORIES = {
    "transport": {"http2", "http3"},
    "path": {"direct", "masque", "masque_migrated", "connect_ip"},
    "tcp_connection": {"none", "shared", "separate"},
}
IDENTITY = ("transport", "path", "payload_bytes", "sample", "tcp_connection")
METRIC_DIRECTIONS = {
    "UDP_RESULT": {"app_goodput_gbps": "higher"},
    "LOAD_RESULT": {"app_goodput_gbps": "higher", "setup_p95_ms": "lower", "setup_p99_ms": "lower",
                    "load_rtt_p95_us_upper": "lower", "load_rtt_p99_us_upper": "lower"},
    "UDP_LATENCY_RESULT": {"rtt_p95_us": "lower", "rtt_p99_us": "lower"},
    "UDP_LOAD_LATENCY_RESULT": {"load_rtt_p95_us_upper": "lower", "load_rtt_p99_us_upper": "lower"},
    "TCP_DOWNLOAD_SUMMARY": {"masque_transfer_mbps_median": "higher"},
    "SERVER_RESOURCE_RESULT": {"cpu_secs_per_gib": "lower", "peak_rss_bytes": "lower"},
}
MIN_PAIRED_ROUNDS = 5


def cases(profile, host_platform=None):
    host_platform = host_platform or sys.platform
    result = [{"name": "udp-h3", "mode": "udp", "transport": "http3", "shards": 1}]
    if profile != "quick":
        result += [
            {"name": "udp-h2", "mode": "udp", "transport": "http2", "shards": 1},
            {"name": "tcp-h3", "mode": "tcp", "transport": "http3", "shards": 1},
            {"name": "tcp-h2", "mode": "tcp", "transport": "http2", "shards": 1},
            {"name": "load-one", "mode": "load", "transport": "http3", "shards": 1, "connections": 1},
            {"name": "load-many", "mode": "load", "transport": "http3", "shards": 1},
            {"name": "load-sharded", "mode": "load", "transport": "http3", "shards": 2},
        ]
    if profile == "gso":
        result += [
            {"name": name, "mode": "udp", "transport": "http3", "shards": 1,
             "quic_gso": quic, "target_gso": target}
            for name, quic, target in [("gso-quic", 1, 0), ("gso-target", 0, 1), ("gso-both", 1, 1)]
        ]
    if host_platform != "linux":
        result = [case for case in result if case["name"] != "load-sharded"]
    if profile == "congestion":
        result = [case for case in result if case["transport"] == "http3"]
    return result


def schedule(workloads, labels, rounds):
    # Reverse both case order and A/B order each round to reduce order bias.
    for round_index in range(rounds):
        ordered_cases = workloads if round_index % 2 == 0 else workloads[::-1]
        ordered_labels = labels if round_index % 2 == 0 else labels[::-1]
        for case in ordered_cases:
            for label in ordered_labels:
                yield round_index + 1, case, label


def parse_records(text):
    records = []
    for line in text.splitlines():
        fields = line.split()
        if not fields or fields[0] not in RECORD_TYPES:
            continue
        record = {"type": fields[0]}
        if record["type"] == "HTTPS_DOWNLOAD_RESULT" and " second_bytes=" in line:
            scalar_fields, _, second_bytes = line.partition(" second_bytes=")
            counts = json.loads(second_bytes)
            if not isinstance(counts, list) or any(type(count) is not int or count < 0 for count in counts):
                raise ValueError("invalid HTTPS per-second byte counters")
            record["second_bytes"] = counts
            fields = scalar_fields.split()
        for field in fields[1:]:
            key, separator, value = field.partition("=")
            if not separator or key in record:
                raise ValueError("malformed or duplicate benchmark field")
            if key in RECORD_CATEGORIES:
                if value not in RECORD_CATEGORIES[key]:
                    raise ValueError("unknown benchmark category")
                record[key] = value
            elif value in ("true", "false"):
                record[key] = value == "true"
            else:
                number = float(value)
                if not math.isfinite(number) or number < 0:
                    raise ValueError("invalid benchmark measurement")
                record[key] = int(value) if value.isdecimal() else number
        records.append(record)
    return records


def validate_records(records, case):
    resources = [r for r in records if r["type"] == "SERVER_RESOURCE_RESULT"]
    if len(resources) != 1 or resources[0].get("peak_rss_bytes", 0) <= 0:
        raise ValueError("server resource measurement missing")
    if case["mode"] == "udp":
        measurements = {(r.get("path"), r.get("payload_bytes")) for r in records if r["type"] == "UDP_RESULT"}
        if measurements != {(path, size) for path in ("direct", "masque") for size in (64, 1200)}:
            raise ValueError("UDP payload or direct baseline measurement missing")
        latency_paths = {r.get("path") for r in records if r["type"] == "UDP_LATENCY_RESULT"}
        if latency_paths != {"direct", "masque"}:
            raise ValueError("UDP latency measurement missing; rebuild the benchmark client")
        if case["transport"] == "http3":
            loaded_payloads = {r.get("payload_bytes") for r in records if r["type"] == "UDP_LOAD_LATENCY_RESULT"}
            if loaded_payloads != {64, 1200}:
                raise ValueError("loaded UDP latency measurement missing; rebuild the benchmark client")
    elif case["mode"] == "load":
        loads = [r for r in records if r["type"] == "LOAD_RESULT"]
        if len(loads) != 1 or any(loads[0].get(k, 1) for k in ("setup_failures", "runtime_failures")):
            raise ValueError("load worker failure or measurement missing")
        if loads[0].get("established", 0) != loads[0].get("connections"):
            raise ValueError("load connections did not all establish")
    elif not any(r["type"] == "TCP_DOWNLOAD_SUMMARY" and "direct_ratio_pct" in r for r in records):
        raise ValueError("TCP direct baseline summary missing")


def identity(record):
    return (record["type"], *(record.get(key) for key in IDENTITY))


def work_records(records):
    """Bulk work done by the proxy, never direct controls or duplicate RTT counts."""
    return [r for r in records if r["type"] in ("LOAD_RESULT", "TCP_DOWNLOAD_RESULT")
            or (r["type"] == "UDP_RESULT" and r.get("path") == "masque")]


def normalize_resources(records):
    # Normalize each run before taking medians. Dividing independent CPU/work
    # medians loses the correlation between work completed and CPU consumed.
    records = [dict(r) for r in records]
    for record in records:
        # Recompute derived values when consuming a previously normalized report.
        for field in ("completed_payload_bytes", "completed_responses", "cpu_secs_per_gib",
                      "cpu_secs_per_million_responses", "completed_work_share_pct"):
            record.pop(field, None)
    resources = [r for r in records if r["type"] == "SERVER_RESOURCE_RESULT"]
    work = work_records(records)
    if len(resources) != 1 or not work or "cpu_secs" not in resources[0]:
        return records
    if len({identity(r) for r in work}) != len(work):
        return records  # Duplicate records must not inflate completed work.
    tcp = all(r["type"] == "TCP_DOWNLOAD_RESULT" for r in work)
    if not tcp and any(r["type"] == "TCP_DOWNLOAD_RESULT" for r in work):
        return records  # A mixed TCP/UDP denominator is not comparable.
    units = [r.get("body_bytes" if tcp else "rx_packets", 0) for r in work]
    sizes = [1 if tcp else r.get("payload_bytes", 0) for r in work]
    if any(value <= 0 for value in [*units, *sizes]):
        return records  # Missing/zero work must not become zero CPU cost.
    completed_bytes = sum(count * size for count, size in zip(units, sizes))
    resource = resources[0]
    resource["completed_payload_bytes"] = completed_bytes
    resource["cpu_secs_per_gib"] = resource["cpu_secs"] * 1024**3 / completed_bytes
    if not tcp:
        resource["completed_responses"] = sum(units)
        resource["cpu_secs_per_million_responses"] = resource["cpu_secs"] * 1e6 / sum(units)
    for record, count in zip(work, units):
        record["completed_work_share_pct"] = count * 100 / sum(units)
    return records


def variable(metric, threshold):
    return metric["median"] == 0 or (metric["max"] - metric["min"]) / metric["median"] * 100 > threshold


DIRECT_RTT_DRIFT_FLOOR_US = 25


def direct_values_drifted(before, after, threshold, metric):
    if before is None or after is None or before <= 0:
        return True
    tolerance = before * threshold / 100
    if metric == "rtt_p95_us":
        tolerance = max(tolerance, DIRECT_RTT_DRIFT_FLOOR_US)
    return not before - tolerance <= after <= before + tolerance


def cpu_work_context(candidate, reference, by_key, threshold):
    """Require the same traffic mix and carry its quality/control caveats to CPU."""
    case = candidate["case"]
    work = {label: {identity(r): r for r in work_records(by_key.values())
                    if r["case"] == case and r["label"] == label}
            for label in ("reference", "candidate")}
    reasons = []
    quality_loss = 0
    direct_drift = False
    if not work["reference"] or work["reference"].keys() != work["candidate"].keys():
        return ["incomparable_workload"], quality_loss, direct_drift
    for key, a in work["reference"].items():
        b = work["candidate"][key]
        shares = [r["metrics"].get("completed_work_share_pct") for r in (a, b)]
        if any(share is None for share in shares):
            reasons.append("missing_or_zero_completed_work")
        else:
            if any(share["samples"] != r["samples"] for share, r in zip(shares, (a, b))):
                reasons.append("incomplete_work_samples")
            if any(variable(share, threshold) for share in shares):
                reasons.append("high_workload_mix_variability")
            if shares[0]["median"] == 0 or abs(shares[1]["median"] / shares[0]["median"] - 1) * 100 > threshold:
                reasons.append("workload_mix_drift")
        if a["samples"] != reference["samples"] or b["samples"] != candidate["samples"]:
            reasons.append("incomplete_work_samples")
        # The runner holds these settings fixed. Also check them when comparing
        # existing records so different connection/window setups cannot qualify.
        for field in ("connections", "streams_per_connection", "active_streams_per_connection",
                      "window", "expiry_ms", "requested_pps_per_connection"):
            av, bv = a["metrics"].get(field), b["metrics"].get(field)
            if (av is None) != (bv is None) or (av and (av["min"] != av["max"] or av != bv)):
                reasons.append("incomparable_workload")
        if a["type"] in ("UDP_RESULT", "LOAD_RESULT"):
            av, bv = [r["metrics"].get("response_shortfall_pct") for r in (a, b)]
            if av is None or bv is None:
                reasons.append("missing_traffic_quality")
            else:
                if av["samples"] != a["samples"] or bv["samples"] != b["samples"]:
                    reasons.append("incomplete_work_samples")
                quality_loss = max(quality_loss, bv["median"] - av["median"])
        direct_key = None
        direct_metric = None
        if a["type"] == "UDP_RESULT":
            direct_key = identity({**a, "type": "UDP_RESULT", "path": "direct", "sample": None})
            direct_metric = "app_goodput_gbps"
        elif a["type"] == "TCP_DOWNLOAD_RESULT":
            direct_key = identity({**a, "type": "DIRECT_TCP_DOWNLOAD_RESULT", "path": None, "payload_bytes": None})
            direct_metric = "transfer_mbps"
        if direct_key:
            controls = [by_key.get((case, label, direct_key)) for label in ("reference", "candidate")]
            values = [r["metrics"].get(direct_metric) if r else None for r in controls]
            if any(value is None for value in values):
                reasons.append("missing_direct_control")
            else:
                if any(value["samples"] != resource["samples"]
                       for value, resource in zip(values, (reference, candidate))):
                    reasons.append("incomplete_direct_control")
                direct_drift |= direct_values_drifted(values[0]["median"], values[1]["median"], threshold, direct_metric)
                if any(variable(value, threshold) for value in values):
                    reasons.append("high_direct_control_variability")
    return list(dict.fromkeys(reasons)), quality_loss, direct_drift


def comparison_records(run):
    records = normalize_resources(run["records"])
    extras = run.get("additional_setup_cohorts", [])
    if not extras:
        return records
    load, = (r for r in records if r["type"] == "LOAD_RESULT")
    samples = [load, *extras]
    fields = ("setup_p50_ms", "setup_p95_ms", "setup_p99_ms")
    topology = ("transport", "connections", "streams_per_connection")
    if any(k not in load for k in topology):
        raise ValueError("load measurement is missing the setup topology")
    for sample in samples:
        if (any(sample.get(k) != load[k] for k in topology)
                or sample.get("established") != load["connections"]):
            raise ValueError("setup cohorts must use the same complete connection topology")
        quantiles = [sample.get(field, 0) for field in fields]
        if min(quantiles) <= 0 or sorted(quantiles) != quantiles:
            raise ValueError("missing or invalid setup percentile")
    # Each burst starts on a fresh server with the same auth preflight. Count
    # their median once per round; extra handshakes do not enter bulk CPU/work.
    for field in fields:
        load[field] = statistics.median(s[field] for s in samples)
    load["setup_cohorts"] = len(samples)
    return records


def aggregate(runs):
    grouped = defaultdict(list)
    for run in runs:
        for record in comparison_records(run):
            grouped[(run["case"], run["label"], identity(record))].append(record)
    result = []
    for (case, label, _), records in grouped.items():
        first = records[0]
        metrics = {}
        for key in dict.fromkeys(k for r in records for k in r):
            if key in IDENTITY or key == "type":
                continue
            values = [r[key] for r in records if key in r and type(r[key]) in (int, float)]
            if values:
                metrics[key] = {"median": statistics.median(values), "min": min(values), "max": max(values),
                                "samples": len(values)}
        result.append({"case": case, "label": label, "type": first["type"],
                       **{k: first[k] for k in IDENTITY if k in first},
                       "samples": len(records), "metrics": metrics})
    return result


def compare(aggregates, threshold, shortfall_tolerance):
    by_key = {(r["case"], r["label"], identity(r)): r for r in aggregates}
    comparisons = []
    for candidate in aggregates:
        if candidate["label"] != "candidate" or candidate.get("path") == "direct":
            continue
        reference = by_key.get((candidate["case"], "reference", identity(candidate)))
        if reference is None:
            continue
        metrics = METRIC_DIRECTIONS.get(candidate["type"], {})
        if candidate["type"] == "SERVER_RESOURCE_RESULT" and any(
                r["case"] == candidate["case"] and r["type"] in ("UDP_RESULT", "LOAD_RESULT") for r in aggregates):
            metrics = {**metrics, "cpu_secs_per_million_responses": "lower"}
        insufficient = min(candidate["samples"], reference["samples"]) < 3
        quality_loss = (candidate["metrics"].get("response_shortfall_pct", {}).get("median", 0)
                        - reference["metrics"].get("response_shortfall_pct", {}).get("median", 0))
        missing_quality = False
        if candidate["type"] == "UDP_LOAD_LATENCY_RESULT":
            throughput_identity = identity({**candidate, "type": "UDP_RESULT", "sample": None})
            a = by_key.get((candidate["case"], "reference", throughput_identity))
            b = by_key.get((candidate["case"], "candidate", throughput_identity))
            if a and b and all("response_shortfall_pct" in r["metrics"] for r in (a, b)):
                quality_loss = b["metrics"]["response_shortfall_pct"]["median"] - a["metrics"]["response_shortfall_pct"]["median"]
            else:
                missing_quality = True
        # Each UDP proxy run has its own direct measurements. Drift in the
        # direct path makes attribution to the server build inconclusive.
        direct_drift = False
        if candidate["type"] == "TCP_DOWNLOAD_SUMMARY":
            a = reference["metrics"].get("direct_transfer_mbps_median", {}).get("median", 0)
            b = candidate["metrics"].get("direct_transfer_mbps_median", {}).get("median", 0)
            direct_drift = direct_values_drifted(a, b, threshold, "direct_transfer_mbps_median")
        if candidate.get("path") == "masque":
            direct_type = "UDP_RESULT" if candidate["type"] == "UDP_LOAD_LATENCY_RESULT" else candidate["type"]
            direct_identity = identity({**candidate, "type": direct_type, "path": "direct"})
            direct_a = by_key.get((candidate["case"], "reference", direct_identity))
            direct_b = by_key.get((candidate["case"], "candidate", direct_identity))
            direct_metric = "app_goodput_gbps" if direct_type == "UDP_RESULT" else "rtt_p95_us"
            if direct_a and direct_b:
                a = direct_a["metrics"].get(direct_metric, {}).get("median", 0)
                b = direct_b["metrics"].get(direct_metric, {}).get("median", 0)
                direct_drift = direct_values_drifted(a, b, threshold, direct_metric)
        for metric, direction in metrics.items():
            normalized_cpu = metric.startswith("cpu_secs_per_")
            a, b = reference["metrics"].get(metric), candidate["metrics"].get(metric)
            if not normalized_cpu and (a is None or b is None):
                continue
            change = (b["median"] / a["median"] - 1) * 100 if a and b and a["median"] else None
            noisy = any(variable(v, threshold) for v in (a, b) if v)
            reasons = []
            metric_quality_loss, metric_direct_drift = quality_loss, direct_drift
            if normalized_cpu:
                reasons, metric_quality_loss, metric_direct_drift = cpu_work_context(candidate, reference, by_key, threshold)
                if not a or not b:
                    reasons.append("missing_or_zero_completed_work")
                elif a["samples"] != reference["samples"] or b["samples"] != candidate["samples"]:
                    reasons.append("incomplete_work_samples")
            if insufficient:
                reasons.append("insufficient_samples")
            if missing_quality:
                reasons.append("missing_traffic_quality")
            if a and a["median"] == 0:
                reasons.append("zero_reference")
            if noisy:
                reasons.append("high_variability")
            if metric_direct_drift:
                reasons.append("direct_control_drift")
            reasons = list(dict.fromkeys(reasons))
            if reasons:
                status = "inconclusive"
            elif metric_quality_loss > shortfall_tolerance:
                status = "regression"
            else:
                benefit = change if direction == "higher" else -change
                status = "regression" if benefit < -threshold else "improvement" if benefit > threshold else "unchanged"
            comparisons.append({"case": candidate["case"], "type": candidate["type"],
                                **{k: candidate[k] for k in IDENTITY if k in candidate},
                                "metric": metric, "change_pct": change, "status": status,
                                "shortfall_increase_pp": metric_quality_loss, "direct_baseline_drift": metric_direct_drift,
                                "insufficient_samples": insufficient, "noisy": noisy,
                                "inconclusive_reasons": reasons})
    return comparisons


def index_paired_rounds(runs):
    indexed = defaultdict(dict)
    for run in runs:
        rounds = indexed[run["case"], run["label"]]
        if run["round"] in rounds:
            raise ValueError("duplicate benchmark round")
        records = {}
        for record in comparison_records(run):
            key = identity(record)
            records[key] = None if key in records else record
        rounds[run["round"]] = records
    return indexed


def paired_median_bounds(values):
    """Return exact one-sided 95% bounds on the median paired change."""
    ordered = sorted(values)
    count = len(ordered)
    tail = 0
    rank = None
    for index in range((count + 1) // 2):
        tail += math.comb(count, index)
        # Under the sign-test null each of the 2**count sign assignments is
        # equally likely. Choose the innermost rank with a tail at most .05.
        if 20 * tail > 2 ** count:
            break
        rank = index
    return None if rank is None else (ordered[rank], ordered[-rank - 1])


UNPAIRED_REASONS = {
    "high_variability",
    "high_direct_control_variability",
    "high_workload_mix_variability",
    "direct_control_drift",
    "workload_mix_drift",
}


def paired_metric_drifted(indexed, case, record_key, metric, threshold, missing_reason="incomplete_direct_control"):
    reference, candidate = (indexed[case, label] for label in ("reference", "candidate"))
    common = sorted(reference.keys() & candidate.keys())
    if not common:
        return True, missing_reason
    drifted_pairs = 0
    for number in common:
        before = (reference[number].get(record_key) or {}).get(metric)
        after = (candidate[number].get(record_key) or {}).get(metric)
        if before is None or after is None or before <= 0:
            return True, missing_reason
        drifted_pairs += direct_values_drifted(before, after, threshold, metric)
    # A majority of pairs must have comparable controls. Opposite excursions
    # cannot validate one another, and both RTT thresholds apply to the same pair.
    return 2 * drifted_pairs >= len(common), None


def paired_cpu_reasons(case, indexed, threshold):
    reference, candidate = (indexed[case, label] for label in ("reference", "candidate"))
    common = sorted(reference.keys() & candidate.keys())
    if not common:
        return [], False
    work_keys = {
        key
        for number in common
        for key, record in reference[number].items()
        if record and (record["type"] in ("LOAD_RESULT", "TCP_DOWNLOAD_RESULT")
                       or (record["type"] == "UDP_RESULT" and record.get("path") == "masque"))
    }
    reasons = []
    direct_drifted = False
    for key in work_keys:
        drifted, error_reason = paired_metric_drifted(
            indexed, case, key, "completed_work_share_pct", threshold, missing_reason="incomplete_work_samples"
        )
        if drifted:
            reasons.append(error_reason or "workload_mix_drift")
        sample = next((reference[number].get(key) for number in common if reference[number].get(key)), None)
        if not sample:
            continue
        direct_key, direct_metric = None, None
        if sample["type"] == "UDP_RESULT":
            direct_key = identity({**sample, "type": "UDP_RESULT", "path": "direct", "sample": None})
            direct_metric = "app_goodput_gbps"
        elif sample["type"] == "TCP_DOWNLOAD_RESULT":
            direct_key = identity({**sample, "type": "DIRECT_TCP_DOWNLOAD_RESULT", "path": None, "payload_bytes": None})
            direct_metric = "transfer_mbps"
        if direct_key:
            drifted, error_reason = paired_metric_drifted(indexed, case, direct_key, direct_metric, threshold)
            if drifted:
                if error_reason:
                    reasons.append(error_reason)
                else:
                    direct_drifted = True
    return list(dict.fromkeys(reasons)), direct_drifted


def paired_shortfall(reference, candidate, rounds, workload_keys):
    """Compare percentage-point differences within each workload and matched round."""
    summaries = []
    for key in workload_keys:
        differences = []
        for number in rounds:
            before, after = ((side[number].get(key) or {}).get("response_shortfall_pct")
                             for side in (reference, candidate))
            if any(type(v) not in (int, float) or not 0 <= v <= 100 for v in (before, after)):
                return None, None
            # The benchmark emits decimal percentages. Subtract before converting
            # back to float so e.g. 2.14% - 1.14% is exactly at a 1 pp limit.
            differences.append(float(Decimal(str(after)) - Decimal(str(before))))
        bounds = paired_median_bounds(differences)
        if bounds is None:
            return None, None
        summaries.append((statistics.median(differences), *bounds))
    # Each contributing payload must qualify on its own, including for CPU
    # metrics shared by several payload sizes. Keep the worst of each statistic.
    median, lower, upper = map(max, zip(*summaries))
    return median, (lower, upper)


def compare_paired(runs, aggregates, threshold, shortfall_tolerance):
    comparisons = compare(aggregates, threshold, shortfall_tolerance)
    indexed = index_paired_rounds(runs)
    udp_work = defaultdict(set)
    for record in work_records(aggregates):
        if record["type"] in ("UDP_RESULT", "LOAD_RESULT"):
            udp_work[record["case"]].add(identity(record))
    for row in comparisons:
        case, key, metric = row["case"], identity(row), row["metric"]
        direction = METRIC_DIRECTIONS[row["type"]].get(metric, "lower")
        reference, candidate = (indexed[case, label] for label in ("reference", "candidate"))
        common = sorted(reference.keys() & candidate.keys())
        reasons = [reason for reason in row["inconclusive_reasons"]
                   if reason not in UNPAIRED_REASONS]
        if reference.keys() != candidate.keys():
            reasons.append("unmatched_rounds")
        paired_direct_drift = False
        if metric.startswith("cpu_secs_per_"):
            cpu_reasons, paired_direct_drift = paired_cpu_reasons(case, indexed, threshold)
            reasons.extend(cpu_reasons)
        elif row["type"] == "TCP_DOWNLOAD_SUMMARY" or row.get("path") == "masque":
            if row["type"] == "TCP_DOWNLOAD_SUMMARY":
                direct_key, direct_metric = key, "direct_transfer_mbps_median"
            else:
                direct_type = "UDP_RESULT" if row["type"] == "UDP_LOAD_LATENCY_RESULT" else row["type"]
                direct_key = identity({**row, "type": direct_type, "path": "direct"})
                direct_metric = "app_goodput_gbps" if direct_type == "UDP_RESULT" else "rtt_p95_us"
            drifted, error_reason = paired_metric_drifted(indexed, case, direct_key, direct_metric, threshold)
            if error_reason:
                reasons.append(error_reason)
            else:
                paired_direct_drift = drifted
        row["direct_baseline_drift"] = bool(paired_direct_drift)
        if paired_direct_drift:
            reasons.append("direct_control_drift")
        changes = []
        setup_counts = set()
        for number in common:
            pair = (reference[number].get(key) or {}, candidate[number].get(key) or {})
            before, after = (record.get(metric) for record in pair)
            if row["type"] == "LOAD_RESULT" and metric.startswith("setup_"):
                setup_counts.update(record.get("setup_cohorts", 1) for record in pair)
            if before is None or after is None or before == 0:
                reasons.append("missing_or_zero_paired_measurement")
                continue
            # Positive values always mean worse performance.
            change = (after - before) / before * 100
            changes.append(-change if direction == "higher" else change)

        if metric.startswith("cpu_secs_per_"):
            quality_keys = udp_work[case]
        elif row["type"] == "UDP_LOAD_LATENCY_RESULT":
            quality_keys = [identity({**row, "type": "UDP_RESULT", "sample": None})]
        elif row["type"] in ("UDP_RESULT", "LOAD_RESULT"):
            quality_keys = [key]
        else:
            quality_keys = []
        shortfall_lower = shortfall_upper = 0
        if quality_keys:
            median, quality_bounds = paired_shortfall(reference, candidate, common, quality_keys)
            row["shortfall_increase_pp"] = median
            row["paired_shortfall_bounds_pp"] = quality_bounds
            if quality_bounds is not None:
                shortfall_lower, shortfall_upper = quality_bounds
            elif len(common) >= MIN_PAIRED_ROUNDS:
                reasons.append("incomplete_paired_shortfall")
        if len(setup_counts) > 1:
            reasons.append("incomparable_setup_cohorts")
        bounds = paired_median_bounds(changes)
        row["paired_rounds"] = len(changes)
        row["paired_median_degradation_pct"] = statistics.median(changes) if changes else None
        row["paired_degradation_bounds_pct"] = bounds
        if bounds is None:
            reasons.append("insufficient_paired_rounds")
        if reasons:
            status = "inconclusive"
        else:
            lower, upper = bounds
            if shortfall_lower > shortfall_tolerance or lower > threshold:
                status = "regression"
            elif shortfall_upper > shortfall_tolerance:
                status = "inconclusive"
                reasons.append("paired_shortfall_bound_crosses_threshold")
            elif upper < -threshold:
                status = "improvement"
            elif upper <= threshold:
                status = "unchanged"
            else:
                status = "inconclusive"
                reasons.append("paired_bound_crosses_regression_threshold")
        row["status"] = status
        row["inconclusive_reasons"] = list(dict.fromkeys(reasons))
    return comparisons


DEFAULT_UDP_BUFFER_BYTES = 4 * 1024 * 1024


def resolve_udp_buffer_bytes(requested, server_buffer_support):
    if requested is not None:
        return requested
    return DEFAULT_UDP_BUFFER_BYTES if all(server_buffer_support.values()) else 0


def cpu_roles(masks, available):
    roles = {}
    used = set()
    for role, mask in zip(("server", "client", "target"), masks):
        fields = mask.split(",")
        if not all(field.isascii() and field.isdecimal() for field in fields):
            raise ValueError("CPU sets must be comma-separated CPU numbers")
        cpus = {int(field) for field in fields}
        if not cpus <= available or used & cpus:
            raise ValueError("CPU sets must be disjoint and within the current process affinity")
        roles[role] = sorted(cpus)
        used.update(cpus)
    return roles


def execute(case, label, server, bin_dir, directory, args):
    # Do not let ambient endpoint, interface, authentication, or tuning
    # variables turn a local benchmark into an infrastructure operation.
    environment = {k: v for k, v in os.environ.items() if not k.startswith("MASQUE_")}
    values = {
        "BENCH_BIN_DIR": bin_dir, "BENCH_SERVER_BIN": server,
        "BENCH_MODE": case["mode"],
        "BENCH_TRANSPORT": case["transport"], "BENCH_SHARDS": case["shards"],
        "BENCH_CC": args.reference_cc if label == "reference" and args.reference_cc else args.cc,
        "BENCH_QUIC_GSO": case.get("quic_gso", 0),
        "BENCH_TARGET_GSO": case.get("target_gso", 0),
        "BENCH_DURATION_SECS": args.duration, "BENCH_WINDOW": args.window,
        "BENCH_EXPIRY_MS": args.expiry_ms, "BENCH_RTT_SAMPLES": args.rtt_samples,
        "TCP_DOWNLOAD_BYTES": args.tcp_bytes, "TCP_DOWNLOAD_REPEATS": 2,
        "LOAD_CONNS": case.get("connections", args.connections), "LOAD_PAYLOAD": 1200,
        "LOAD_DURATION_SECS": args.duration, "LOAD_WINDOW": args.window,
        "LOAD_EXPIRY_MS": args.expiry_ms, "LOAD_WARM_AUTH": 1,
    }
    udp_buffer_bytes = args.udp_buffer_bytes
    # Inherited defaults may differ between builds. An explicit zero keeps
    # the OS defaults on supported builds and is omitted on older builds.
    if udp_buffer_bytes or args.server_buffer_support[label]:
        values["BENCH_UDP_RECV_BUFFER_SIZE"] = udp_buffer_bytes
        values["BENCH_UDP_SEND_BUFFER_SIZE"] = udp_buffer_bytes
    for role, cpus in args.cpu_roles.items():
        values[f"BENCH_{role.upper()}_CPUS"] = ",".join(map(str, cpus))
    environment.update({"MASQUE_" + k: str(v) for k, v in values.items()})
    records = run_network_bench(environment, directory, max(120, args.duration * 8 + 90))
    validate_records(records, case)
    run = {"case": case["name"], "label": label, "records": normalize_resources(records)}
    if case["mode"] == "load" and args.setup_cohorts > 1:
        extras = []
        for number in range(2, args.setup_cohorts + 1):
            measurements = run_network_bench({**environment, "MASQUE_LOAD_SETUP_ONLY": "1"},
                                             directory / f"setup-{number}", 120)
            cohort = [r for r in measurements if r["type"] == "LOAD_SETUP_RESULT"]
            if len(cohort) != 1:
                raise ValueError("setup measurement missing; rebuild the benchmark client")
            extras.append(cohort[0])
        run["additional_setup_cohorts"] = extras
        comparison_records(run)  # Reject a partial cohort before checkpointing the run.
    return run


def run_network_bench(environment, directory, timeout):
    directory.mkdir(mode=0o700)
    log_path = directory / "output.log"
    with log_path.open("w") as log:
        process = subprocess.Popen(["bash", str(ROOT / "scripts/network-bench.sh")], cwd=ROOT,
                                   env={**environment, "MASQUE_BENCH_RESULTS_DIR": str(directory)},
                                   stdout=log, stderr=subprocess.STDOUT,
                                   start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            raise
    if code:
        raise ValueError("benchmark workload failed; inspect the private run log")
    return parse_records(log_path.read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("quick", "standard", "gso", "congestion"), default="standard")
    parser.add_argument("--case", action="append", dest="selected_cases", metavar="NAME",
                        help="run a named case from the selected profile; may be repeated")
    parser.add_argument("--bin-dir", type=Path, help="prebuilt workspace binaries; skips the build")
    parser.add_argument("--server", type=Path, help="candidate server, defaults to bin-dir/masque-server")
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument("--reference-server", type=Path, help="another compatible MASQUE Server build for alternating A/B runs")
    reference.add_argument("--reference-cc", choices=("cubic", "reno", "bbr2"),
                           help="compare controllers on the same server binary instead of changing the build")
    parser.add_argument("--output", type=Path, help="new private output directory outside the checkout")
    parser.add_argument("--rounds", type=int,
                        help="fixed number of rounds (default: 16 with a paired reference, 3 otherwise)")
    parser.add_argument("--duration", type=int, default=3)
    parser.add_argument("--window", type=int, default=256)
    parser.add_argument("--expiry-ms", type=int, default=1000)
    parser.add_argument("--rtt-samples", type=int,
                        help="idle probes per path (1024 with a paired reference, 100 otherwise)")
    parser.add_argument("--setup-cohorts", type=int,
                        help="fresh setup bursts per load run (1..9; 9 with a paired reference, 1 otherwise)")
    parser.add_argument("--connections", type=int, default=8)
    parser.add_argument("--tcp-bytes", type=int, help="TCP body bytes (512 MiB with a paired reference, 64 MiB otherwise)")
    parser.add_argument("--cpu-sets", nargs=3, metavar=("SERVER", "CLIENT", "TARGET"),
                        help="Linux only: disjoint comma-separated CPU numbers for the three benchmark roles")
    parser.add_argument("--cc", choices=("cubic", "reno", "bbr2"), default="cubic")
    parser.add_argument("--udp-buffer-bytes", type=int, default=None,
                        help="QUIC socket buffer size in bytes (0..16777216; defaults to 4 MiB when supported by all server binaries)")
    parser.add_argument("--regression-pct", type=float, default=10)
    parser.add_argument("--shortfall-tolerance-pp", type=float, default=1)
    parser.add_argument("--comparison", choices=("range", "paired"), default="range",
                        help="compare absolute run ranges or paired changes within each round")
    parser.add_argument("--fail-on-regression", action="store_true")
    args = parser.parse_args()
    has_reference = bool(args.reference_server or args.reference_cc)
    paired = has_reference and args.comparison == "paired"
    if args.rounds is None:
        args.rounds = 16 if paired else 3
    if args.rtt_samples is None:
        args.rtt_samples = 1024 if paired else 100
    if args.setup_cohorts is None:
        args.setup_cohorts = 9 if paired else 1
    if args.tcp_bytes is None:
        args.tcp_bytes = (512 if paired else 64) * 1024**2
    args.cpu_roles = {}
    if args.cpu_sets:
        if sys.platform != "linux":
            parser.error("--cpu-sets requires Linux")
        try:
            args.cpu_roles = cpu_roles(args.cpu_sets, os.sched_getaffinity(0))
        except ValueError as error:
            parser.error(str(error))
    if not 1 <= args.setup_cohorts <= 9:
        parser.error("setup-cohorts must be 1..9")
    if args.reference_cc == args.cc:
        parser.error("choose different candidate and reference controllers")
    if not 1 <= args.rounds <= 32 or not 1 <= args.duration <= 3600:
        parser.error("rounds must be 1..32 and duration 1..3600 seconds")
    if not 1 <= args.window <= 1000 or not 1 <= args.expiry_ms <= 60000 or not 1 <= args.rtt_samples <= 10000:
        parser.error("window, expiry, or RTT sample count is outside the benchmark limits")
    if not 1 <= args.connections <= 128 or not 1 <= args.tcp_bytes <= 16 * 1024**3:
        parser.error("connections must be 1..128 and TCP bytes 1..16 GiB")
    if not 0 < args.regression_pct <= 100 or not 0 <= args.shortfall_tolerance_pp <= 100:
        parser.error("invalid regression threshold")
    if args.udp_buffer_bytes is not None and not 0 <= args.udp_buffer_bytes <= 16 * 1024 * 1024:
        parser.error("udp-buffer-bytes must be 0..16777216")
    if args.fail_on_regression and (not has_reference or args.rounds < 3):
        parser.error("a regression gate requires a reference and at least three rounds")
    if args.fail_on_regression and args.comparison == "paired" and args.rounds < MIN_PAIRED_ROUNDS:
        parser.error(f"a paired regression gate requires at least {MIN_PAIRED_ROUNDS} rounds")
    if args.profile == "gso" and sys.platform != "linux":
        parser.error("the GSO profile requires Linux")
    workloads = cases(args.profile)
    if args.selected_cases:
        names = set(args.selected_cases)
        if names - {case["name"] for case in workloads}:
            parser.error("requested case is unavailable in this profile or on this platform")
        workloads = [case for case in workloads if case["name"] in names]
    output = args.output.resolve() if args.output else Path(tempfile.mkdtemp(prefix="masque-baseline-"))
    if output == ROOT or ROOT in output.parents:
        parser.error("benchmark artifacts must stay outside the checkout")
    if args.output:
        output.mkdir(mode=0o700, parents=True)
    os.chmod(output, 0o700)
    if not args.output:
        print(f"Private report directory: {output}", flush=True)
    if not args.bin_dir:
        subprocess.run(["cargo", "build", "--workspace", "--release", "--locked"], cwd=ROOT, check=True)
    bin_dir = (args.bin_dir or ROOT / "target/release").resolve()
    servers = {"candidate": (args.server or bin_dir / "masque-server").resolve()}
    if has_reference:
        servers["reference"] = args.reference_server.resolve() if args.reference_server else servers["candidate"]
    for path in [*servers.values(), bin_dir / "masque-e2e"]:
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error("an executable is missing; build the release workspace first")
    labels = ["reference", "candidate"] if has_reference else ["candidate"]
    server_blobs = {label: path.read_bytes() for label, path in servers.items()}
    args.server_buffer_support = {
        label: b"udp_recv_buffer_size" in blob for label, blob in server_blobs.items()
    }
    args.udp_buffer_bytes = resolve_udp_buffer_bytes(args.udp_buffer_bytes, args.server_buffer_support)
    report = {
        "schema_version": 2, "platform": {"os": sys.platform, "arch": platform.machine()},
        "server_sha256": {label: hashlib.sha256(blob).hexdigest() for label, blob in server_blobs.items()},
        "client_sha256": hashlib.sha256((bin_dir / "masque-e2e").read_bytes()).hexdigest(),
        "config": {key: getattr(args, key) for key in ("rounds", "duration", "window", "expiry_ms", "rtt_samples", "setup_cohorts", "connections", "tcp_bytes", "cpu_roles", "cc", "reference_cc", "udp_buffer_bytes", "regression_pct", "shortfall_tolerance_pp", "comparison")},
        "controllers": {label: args.reference_cc if label == "reference" and args.reference_cc else args.cc for label in labels},
        "cases": workloads, "runs": [], "complete": False,
        "skipped_cases": ([{"name": "load-sharded", "reason": "linux_only"}]
                          if args.profile != "quick" and sys.platform != "linux" else []),
    }
    report_path = output / "report.json"
    report_path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    for round_number, case, label in schedule(workloads, labels, args.rounds):
        print(f"round={round_number} case={case['name']} build={label}", flush=True)
        directory = output / f"{round_number}-{case['name']}-{label}"
        run = execute(case, label, servers[label], bin_dir, directory, args)
        report["runs"].append({"round": round_number, **run})
        report_path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    report["aggregates"] = aggregate(report["runs"])
    report["comparisons"] = []
    if has_reference:
        arguments = (report["aggregates"], args.regression_pct, args.shortfall_tolerance_pp)
        if args.comparison == "paired":
            report["comparisons"] = compare_paired(report["runs"], *arguments)
        else:
            report["comparisons"] = compare(*arguments)
    report["complete"] = True
    report_path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    summary = {"completed_runs": len(report["runs"]),
               **{status: sum(c["status"] == status for c in report["comparisons"]) for status in ("regression", "improvement", "unchanged", "inconclusive")}}
    print(json.dumps(summary))
    if args.fail_on_regression:
        if summary["regression"]:
            return 3
        if summary["inconclusive"] or not report["comparisons"]:
            return 4
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        # Raw process output, command arguments, and local paths stay private.
        print(f"Performance baseline failed ({type(error).__name__}); inspect private run logs.", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)
