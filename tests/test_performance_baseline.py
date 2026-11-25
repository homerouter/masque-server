import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("performance_baseline", ROOT / "scripts/performance-baseline.py")
baseline = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(baseline)


def udp_runs(reference=1, candidate=1, shortfall=0, direct_candidate=1, rounds=3):
    runs = []
    for round_number in range(rounds):
        for label, throughput in [("reference", reference), ("candidate", candidate)]:
            if isinstance(throughput, list):
                throughput = throughput[round_number]
            runs.append({"round": round_number + 1, "case": "udp-h3", "label": label, "records": [
                {"type": "UDP_RESULT", "transport": "http3", "path": "masque", "payload_bytes": 64,
                 "app_goodput_gbps": throughput, "response_shortfall_pct": shortfall if label == "candidate" else 0},
                {"type": "UDP_RESULT", "transport": "http3", "path": "direct", "payload_bytes": 64,
                 "app_goodput_gbps": direct_candidate if label == "candidate" else 1, "response_shortfall_pct": 0},
            ]})
    return runs


class ReportingTests(unittest.TestCase):
    def comparison(self, **kwargs):
        result = baseline.compare(baseline.aggregate(udp_runs(**kwargs)), 10, 1)
        self.assertEqual(len(result), 1)  # Direct controls are never build regressions.
        return result[0]

    def test_faster_with_more_unanswered_requests_is_not_an_improvement(self):
        self.assertEqual(self.comparison(candidate=1.5, shortfall=5)["status"], "regression")

    def test_loaded_rtt_improvement_does_not_hide_more_expired_requests(self):
        runs = udp_runs(shortfall=5)
        for run in runs:
            run["records"].append({"type": "UDP_LOAD_LATENCY_RESULT", "transport": "http3",
                                   "path": "masque", "payload_bytes": 64,
                                   "load_rtt_p95_us_upper": 50 if run["label"] == "candidate" else 100})
        comparisons = baseline.compare(baseline.aggregate(runs), 10, 1)
        latency = next(r for r in comparisons if r["type"] == "UDP_LOAD_LATENCY_RESULT")
        self.assertEqual(latency["status"], "regression")

    def test_direct_path_drift_prevents_attribution_to_the_server(self):
        result = self.comparison(candidate=0.7, direct_candidate=0.7)
        self.assertTrue(result["direct_baseline_drift"])
        self.assertEqual(result["status"], "inconclusive")

    def test_noisy_or_short_runs_cannot_fail_a_regression_gate(self):
        noisy = self.comparison(candidate=[0.4, 0.7, 1.0])
        self.assertEqual(noisy["status"], "inconclusive")
        self.assertIn("high_variability", noisy["inconclusive_reasons"])
        short = self.comparison(candidate=0.7, rounds=1)
        self.assertEqual(short["status"], "inconclusive")
        self.assertIn("insufficient_samples", short["inconclusive_reasons"])

    def test_stable_speed_changes_have_the_expected_direction(self):
        self.assertEqual(self.comparison(candidate=0.7)["status"], "regression")
        self.assertEqual(self.comparison(candidate=1.3)["status"], "improvement")
        self.assertEqual(self.comparison(candidate=1.01)["status"], "unchanged")

    def paired_comparison(self, runs):
        result = baseline.compare_paired(runs, baseline.aggregate(runs), 10, 1)
        self.assertEqual(len(result), 1)
        return result[0]

    def test_paired_gate_accounts_for_shared_run_drift(self):
        work = [100, 65, 110, 80, 95]
        runs = udp_runs(reference=work, candidate=work, rounds=len(work))
        self.assertEqual(baseline.compare(baseline.aggregate(runs), 10, 1)[0]["status"], "inconclusive")
        result = self.paired_comparison(runs)
        self.assertEqual(result["status"], "unchanged")
        self.assertEqual(result["paired_degradation_bounds_pct"], (0, 0))

    def test_paired_gate_detects_consistent_regression_amid_shared_drift(self):
        work = [100, 65, 110, 80, 95]
        runs = udp_runs(reference=work, candidate=[n * 0.8 for n in work], rounds=len(work))
        result = self.paired_comparison(runs)
        self.assertEqual(result["status"], "regression")
        self.assertAlmostEqual(result["paired_median_degradation_pct"], 20)

    def test_paired_gate_keeps_uncertain_regressions_inconclusive(self):
        result = self.paired_comparison(udp_runs(candidate=[1, 1, 1, 1, 0.8], rounds=5))
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("paired_bound_crosses_regression_threshold", result["inconclusive_reasons"])
        self.assertEqual(self.paired_comparison(udp_runs(candidate=[1] * 8 + [0.8], rounds=9))["status"], "unchanged")

    def test_paired_gate_requires_enough_complete_rounds(self):
        result = self.paired_comparison(udp_runs())
        self.assertIn("insufficient_paired_rounds", result["inconclusive_reasons"])
        runs = udp_runs(rounds=6)
        runs[-1]["round"] = 7
        result = self.paired_comparison(runs)
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("unmatched_rounds", result["inconclusive_reasons"])

    def test_paired_gate_preserves_direct_control_and_shortfall_checks(self):
        result = self.paired_comparison(udp_runs(candidate=0.7, direct_candidate=0.7, rounds=5))
        self.assertEqual(result["status"], "inconclusive")
        self.assertIn("direct_control_drift", result["inconclusive_reasons"])
        result = self.paired_comparison(udp_runs(candidate=1.5, shortfall=5, rounds=5))
        self.assertEqual(result["status"], "regression")

    def test_udp_shortfall_pairs_guard_throughput_loaded_latency_and_cpu_by_payload(self):
        runs = resource_runs(rounds=16)
        reference = [0] * 7 + [5] * 2 + [10] * 7
        candidate = [2] * 7 + [7] * 2 + [5] * 4 + [12] * 3
        for run in runs:
            large = next(r for r in run["records"] if r.get("path") == "masque" and r["payload_bytes"] == 1200)
            large["response_shortfall_pct"] = (reference if run["label"] == "reference" else candidate)[run["round"]]
            run["records"].append({"type": "UDP_LOAD_LATENCY_RESULT", "path": "masque", "transport": "http3",
                                   "payload_bytes": 1200, "load_rtt_p99_us_upper": 100})
        aggregates = baseline.aggregate(runs)
        independent = baseline.compare(aggregates, 10, 1)
        self.assertTrue(all(r["shortfall_increase_pp"] == 0 for r in independent))
        observed = set()
        for row in baseline.compare_paired(runs, aggregates, 10, 1):
            if row.get("payload_bytes") == 1200 or row["metric"].startswith("cpu_secs_per_"):
                self.assertEqual(row["shortfall_increase_pp"], 2)
                self.assertEqual(row["paired_shortfall_bounds_pp"], (2, 2))
                self.assertEqual(row["status"], "regression", row)
                observed.add(row["metric"])
            else:
                self.assertEqual(row["status"], "unchanged", row)
        self.assertEqual(observed, {"app_goodput_gbps", "load_rtt_p99_us_upper",
                                    "cpu_secs_per_gib", "cpu_secs_per_million_responses"})

    def test_shortfall_uncertainty_and_missing_measurements_block_load_improvements(self):
        runs = resource_runs("load", candidate_cpu=1, rounds=5)
        for run in runs:
            run["records"][1]["app_goodput_gbps"] = 1 if run["label"] == "reference" else 2
        load = runs[-1]["records"][1]
        for value, reason in ((1, None), (2, "paired_shortfall_bound_crosses_threshold"),
                              (None, "incomplete_paired_shortfall")):
            with self.subTest(value=value):
                if value is None:
                    del load["response_shortfall_pct"]
                else:
                    load["response_shortfall_pct"] = value
                compared = baseline.compare_paired(runs, baseline.aggregate(runs), 10, 1)
                for row in (r for r in compared if r["metric"] != "peak_rss_bytes"):
                    if reason is None:
                        self.assertEqual(row["status"], "improvement", row)
                    else:
                        self.assertEqual(row["status"], "inconclusive", row)
                        self.assertIn(reason, row["inconclusive_reasons"])

    def test_loaded_latency_requires_its_own_shortfall_samples(self):
        runs = udp_runs(rounds=5)
        for run in runs:
            if run["label"] == "candidate":
                del run["records"][0]["response_shortfall_pct"]
            run["records"].append({"type": "UDP_LOAD_LATENCY_RESULT", "path": "masque", "transport": "http3",
                                   "payload_bytes": 64, "load_rtt_p95_us_upper": 100})
        rows = baseline.compare_paired(runs, baseline.aggregate(runs), 10, 1)
        self.assertEqual({r["type"] for r in rows}, {"UDP_RESULT", "UDP_LOAD_LATENCY_RESULT"})
        for row in rows:
            self.assertEqual(row["status"], "inconclusive", row)
            self.assertIn("incomplete_paired_shortfall", row["inconclusive_reasons"])
            self.assertIsNone(row["paired_shortfall_bounds_pp"])

    def test_paired_shortfall_includes_the_exact_decimal_tolerance(self):
        runs = udp_runs(shortfall=2.14, rounds=5)
        for run in runs[::2]:
            run["records"][0]["response_shortfall_pct"] = 1.14
        row = self.paired_comparison(runs)
        self.assertEqual(row["paired_shortfall_bounds_pp"], (1, 1))
        self.assertEqual(row["status"], "unchanged")

    def test_paired_controls_must_be_comparable_within_a_majority_of_pairs(self):
        self.assertFalse(baseline.direct_values_drifted(1.0, 1.1, 10, "app_goodput_gbps"))
        for controls in ([0.8, 0.8, 1.0, 1.2, 1.2], [0.8, 1.0, 1.0, 1.0, 1.2, 1.2]):
            with self.subTest(controls=controls):
                runs = udp_runs(rounds=len(controls))
                for run, control in zip(runs[1::2], controls):
                    run["records"][1]["app_goodput_gbps"] = control
                result = self.paired_comparison(runs)
                self.assertIn("direct_control_drift", result["inconclusive_reasons"])

    def test_missing_paired_direct_controls_block_attribution(self):
        runs = udp_runs(rounds=5)
        for run in runs:
            run["records"].pop()
        result = self.paired_comparison(runs)
        self.assertIn("incomplete_direct_control", result["inconclusive_reasons"])

    def test_paired_direct_rtt_applies_both_limits_to_each_individual_pair(self):
        runs = []
        for number, (before, after) in enumerate([(10, 18), (10, 18), (1000, 1050), (1000, 1050), (100, 130)]):
            for label, control in (("reference", before), ("candidate", after)):
                runs.append({"round": number, "case": "udp-h3", "label": label, "records": [
                    {"type": "UDP_LATENCY_RESULT", "path": "masque", "payload_bytes": 64, "rtt_p95_us": 100},
                    {"type": "UDP_LATENCY_RESULT", "path": "direct", "payload_bytes": 64, "rtt_p95_us": control},
                ]})
        self.assertEqual(self.paired_comparison(runs)["status"], "unchanged")

    def test_fixed_sixteen_pairs_bound_resists_four_isolated_excursions(self):
        runs = udp_runs(candidate=[1.0] * 12 + [0.70] * 4, rounds=16)
        self.assertEqual(self.paired_comparison(runs)["status"], "unchanged")
        runs = udp_runs(candidate=[1.0] * 11 + [0.70] * 5, rounds=16)
        self.assertEqual(self.paired_comparison(runs)["status"], "inconclusive")
        self.assertEqual(self.paired_comparison(udp_runs(candidate=0.8, rounds=16))["status"], "regression")

    def test_cli_selects_a_fixed_round_count_and_honors_an_explicit_override(self):
        def measured(case, label, *_):
            return {"case": case["name"], "label": label, "records": udp_runs(rounds=1)[0]["records"]}

        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            server = directory / "masque-server"
            for binary in (server, directory / "masque-e2e"):
                binary.touch(mode=0o700)
            for flags, expected in (([], 3), (["--comparison", "paired"], 16),
                                    (["--comparison", "paired", "--rounds", "5", "--case", "udp-h3"], 5)):
                output = directory / str(expected)
                command = ["benchmark", "--bin-dir", str(directory), "--reference-server", str(server),
                           "--output", str(output), "--profile", "quick", "--fail-on-regression", *flags]
                with self.subTest(flags=flags), patch.object(sys, "argv", command), \
                        patch.object(baseline, "execute", side_effect=measured), patch("builtins.print"):
                    self.assertEqual(baseline.main(), 0)
                report = json.loads((output / "report.json").read_text())
                self.assertEqual(report["config"]["rounds"], expected)
                self.assertEqual(report["config"]["rtt_samples"], 100 if expected == 3 else 1024)
                self.assertEqual(report["config"]["setup_cohorts"], 1 if expected == 3 else 9)
                self.assertEqual(report["config"]["tcp_bytes"], (64 if expected == 3 else 512) * 1024**2)
                self.assertEqual(len(report["runs"]), expected * 2)
            selected = directory / "selected"
            command = ["benchmark", "--bin-dir", str(directory), "--output", str(selected),
                       "--rounds", "1", "--case", "load-one", "--case", "udp-h2"]
            with patch.object(sys, "argv", command), patch.object(baseline, "execute", side_effect=measured), \
                    patch("builtins.print"):
                self.assertEqual(baseline.main(), 0)
            report = json.loads((selected / "report.json").read_text())
            self.assertEqual([case["name"] for case in report["cases"]], ["udp-h2", "load-one"])

    def test_cpu_placement_respects_role_boundaries_and_the_allowed_mask(self):
        allowed = {0, 2, 4, 6}
        self.assertEqual(baseline.cpu_roles(["2,0", "4", "6"], allowed),
                         {"server": [0, 2], "client": [4], "target": [6]})
        for masks in (["0", "0,2", "4"], ["0", "2", "1"], ["0", "", "2"], ["0-2", "4", "6"]):
            with self.subTest(masks=masks), self.assertRaises(ValueError):
                baseline.cpu_roles(masks, allowed)

    def test_repeated_setup_preserves_the_bulk_sample_and_cannot_mask_consistent_slowdown(self):
        runs = resource_runs("load", rounds=16)
        for run in runs:
            load = run["records"][1]
            normal = 12 if run["label"] == "candidate" else 10
            load.update(transport="http3", established=8, streams_per_connection=1,
                        setup_p50_ms=3, setup_p95_ms=9, setup_p99_ms=9)
            cohort = {**load, "type": "LOAD_SETUP_RESULT", "setup_p95_ms": normal, "setup_p99_ms": normal}
            run["additional_setup_cohorts"] = [cohort, dict(cohort), dict(cohort), dict(cohort)]
        normalized = baseline.comparison_records(runs[1])
        self.assertEqual(normalized[0], baseline.normalize_resources(runs[1]["records"])[0])
        self.assertEqual(normalized[1]["setup_p99_ms"], 12)
        self.assertEqual(runs[1]["records"][1]["setup_p99_ms"], 9)
        def setup_results():
            return [r for r in baseline.compare_paired(runs, baseline.aggregate(runs), 10, 1)
                    if r["metric"] == "setup_p99_ms"]
        result, = setup_results()
        self.assertEqual((result["status"], result["paired_rounds"]), ("regression", 16))
        runs[1]["additional_setup_cohorts"].pop()
        result, = setup_results()
        self.assertIn("incomparable_setup_cohorts", result["inconclusive_reasons"])
        runs[1]["additional_setup_cohorts"][0]["established"] = 7
        with self.assertRaises(ValueError):
            baseline.comparison_records(runs[1])
        runs[1]["records"][1].pop("streams_per_connection")
        with self.assertRaises(ValueError):
            baseline.comparison_records(runs[1])

    def test_machine_records_reject_unsafe_strings_and_non_finite_values(self):
        for line in ["UDP_RESULT path=example.invalid", "UDP_RESULT rx_pps=nan", "UDP_RESULT rx_pps=inf",
                     "UDP_RESULT rx_pps=1 rx_pps=2", "UDP_RESULT rx_pps=-1"]:
            with self.subTest(line=line), self.assertRaises(ValueError):
                baseline.parse_records(line)

    def test_parse_and_summarize_additional_workload_records(self):
        records = baseline.parse_records(
            "BENCH_RESULT path=connect_ip payload_bytes=64 rx_pps=10.5\n"
            "H2_LOAD_RESULT connections=2 payload_bytes=64 rx_packets=100\n"
            "H3_MIXED_RESULT tcp_connection=shared udp_rx_pps=300 tcp_mbps=400\n"
            "H3_MIXED_RESULT tcp_connection=separate udp_rx_pps=301 tcp_mbps=402\n"
            "HTTPS_DOWNLOAD_RESULT transport=http3 body_bytes=123 body_complete=true second_bytes=[23, 100]\n"
        )
        self.assertEqual([r["type"] for r in records], [
            "BENCH_RESULT", "H2_LOAD_RESULT", "H3_MIXED_RESULT", "H3_MIXED_RESULT", "HTTPS_DOWNLOAD_RESULT"
        ])
        self.assertEqual(records[-1]["second_bytes"], [23, 100])
        self.assertTrue(records[-1]["body_complete"])
        aggregates = baseline.aggregate([{"case": "extra", "label": "candidate", "records": records}])
        self.assertEqual(len(aggregates), 5)
        self.assertEqual(aggregates[0]["path"], "connect_ip")
        self.assertEqual(aggregates[3]["tcp_connection"], "separate")
        self.assertEqual(aggregates[-1]["metrics"]["body_bytes"]["median"], 123)

    def test_reject_invalid_extended_record_fields(self):
        for line in [
            'H3_MIXED_RESULT tcp_connection=example.invalid',
            'HTTPS_DOWNLOAD_RESULT second_bytes=[0, -1]',
            'HTTPS_DOWNLOAD_RESULT second_bytes=[true]',
            'HTTPS_DOWNLOAD_RESULT second_bytes=["example.invalid"]',
        ]:
            with self.subTest(line=line), self.assertRaises(ValueError):
                baseline.parse_records(line)

    def test_failed_load_workers_and_missing_controls_are_not_valid_baselines(self):
        resources = {"type": "SERVER_RESOURCE_RESULT", "peak_rss_bytes": 1024}
        load = {"type": "LOAD_RESULT", "connections": 8, "established": 7, "setup_failures": 1, "runtime_failures": 0}
        with self.assertRaises(ValueError):
            baseline.validate_records([resources, load], {"mode": "load"})
        with self.assertRaises(ValueError):
            baseline.validate_records([resources], {"mode": "udp"})

    def test_each_case_runs_both_builds_with_alternating_order(self):
        cases = baseline.cases("standard")
        schedule = list(baseline.schedule(cases, ["reference", "candidate"], 3))
        self.assertEqual(len(schedule), len(cases) * 2 * 3)
        for round_number in (1, 2, 3):
            entries = [(c["name"], label) for r, c, label in schedule if r == round_number]
            self.assertEqual(set(entries), {(c["name"], label) for c in cases for label in ("reference", "candidate")})
        self.assertEqual(schedule[0][2], "reference")
        self.assertEqual(next(label for r, _, label in schedule if r == 2), "candidate")

    def test_sharding_is_only_scheduled_on_supported_platforms(self):
        self.assertIn("load-sharded", {c["name"] for c in baseline.cases("standard", "linux")})
        self.assertNotIn("load-sharded", {c["name"] for c in baseline.cases("standard", "darwin")})

    def test_congestion_profile_only_compares_quic_workloads(self):
        workloads = baseline.cases("congestion", "linux")
        self.assertTrue(all(c["transport"] == "http3" for c in workloads))
        self.assertEqual({c["mode"] for c in workloads}, {"udp", "tcp", "load"})

    def test_auto_udp_buffer_tuning_requires_support_from_all_server_binaries(self):
        self.assertEqual(
            baseline.resolve_udp_buffer_bytes(None, {"reference": True, "candidate": True}),
            4 * 1024 * 1024,
        )
        self.assertEqual(
            baseline.resolve_udp_buffer_bytes(None, {"reference": False, "candidate": True}),
            0,
        )
        self.assertEqual(
            baseline.resolve_udp_buffer_bytes(2097152, {"reference": False, "candidate": True}),
            2097152,
        )

    def test_os_socket_buffers_are_explicit_on_builds_that_support_buffer_settings(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            reference = directory / "reference"
            candidate = directory / "masque-server"
            for binary in (reference, candidate, directory / "masque-e2e"):
                binary.touch(mode=0o700)
            candidate.write_bytes(b"udp_recv_buffer_size")
            for name, flags, expected_reference in (("legacy", [], None), ("explicit", ["--udp-buffer-bytes", "0"], "0")):
                if name == "explicit":
                    reference.write_bytes(b"udp_recv_buffer_size")
                command = ["benchmark", "--bin-dir", str(directory), "--reference-server", str(reference),
                           "--output", str(directory / name), "--rounds", "1", "--case", "tcp-h2", *flags]
                with self.subTest(name=name), patch.object(sys, "argv", command), \
                        patch.object(baseline, "run_network_bench", return_value=[]) as bench, \
                        patch.object(baseline, "validate_records"), patch("builtins.print"):
                    self.assertEqual(baseline.main(), 0)
                issued = {Path(call.args[0]["MASQUE_BENCH_SERVER_BIN"]).name: call.args[0]
                          for call in bench.call_args_list}
                for direction in ("RECV", "SEND"):
                    variable = f"MASQUE_BENCH_UDP_{direction}_BUFFER_SIZE"
                    self.assertEqual(issued[reference.name].get(variable), expected_reference)
                    self.assertEqual(issued[candidate.name].get(variable), "0")


def resource_runs(mode="udp", candidate_cpu=2, candidate_work=1000, rounds=3):
    runs = []
    for round_number in range(rounds):
        for label in ("reference", "candidate"):
            cpu = candidate_cpu if label == "candidate" else 2
            count = candidate_work if label == "candidate" else 1000
            records = [{"type": "SERVER_RESOURCE_RESULT", "cpu_secs": cpu, "peak_rss_bytes": 1024}]
            if mode == "udp":
                for size in (64, 1200):
                    for path in ("masque", "direct"):
                        records.append({"type": "UDP_RESULT", "path": path, "transport": "http3",
                                        "payload_bytes": size, "rx_packets": count if path == "masque" else 5000,
                                        "app_goodput_gbps": 1, "response_shortfall_pct": 0})
            elif mode == "load":
                records.append({"type": "LOAD_RESULT", "payload_bytes": 1200, "rx_packets": count,
                                "connections": 8, "window": 256, "expiry_ms": 1000,
                                "response_shortfall_pct": 0})
            else:
                for sample in (1, 2):
                    records.append({"type": "TCP_DOWNLOAD_RESULT", "transport": "http2",
                                    "sample": sample, "body_bytes": count, "transfer_mbps": 1})
                    records.append({"type": "DIRECT_TCP_DOWNLOAD_RESULT", "transport": "http2",
                                    "sample": sample, "body_bytes": 999999, "transfer_mbps": 1})
            runs.append({"round": round_number, "case": mode, "label": label, "records": records})
    return runs


class CpuEfficiencyTests(unittest.TestCase):
    def comparisons(self, runs):
        return [c for c in baseline.compare(baseline.aggregate(runs), 10, 1)
                if c["metric"].startswith("cpu_secs_per_")]

    def assert_cpu_status(self, runs, status, reason=None):
        results = self.comparisons(runs)
        self.assertTrue(results)
        for result in results:
            self.assertEqual(result["status"], status, result)
            if reason:
                self.assertIn(reason, result["inconclusive_reasons"])
        return results

    def test_more_work_with_proportional_cpu_is_not_a_regression(self):
        for mode in ("udp", "load", "tcp"):
            with self.subTest(mode=mode):
                runs = resource_runs(mode, candidate_cpu=4, candidate_work=2000)
                self.assert_cpu_status(runs, "unchanged")
                aggregates = baseline.aggregate(runs)
                resource = next(r for r in aggregates if r["label"] == "candidate" and r["type"] == "SERVER_RESOURCE_RESULT")
                self.assertEqual(resource["metrics"]["cpu_secs"]["median"], 4)
                self.assertNotIn("cpu_secs", {r["metric"] for r in baseline.compare(aggregates, 10, 1)})

    def test_per_work_changes_still_detect_real_regressions_and_improvements(self):
        for mode in ("udp", "load", "tcp"):
            with self.subTest(mode=mode):
                self.assert_cpu_status(resource_runs(mode, candidate_cpu=3), "regression")
                self.assert_cpu_status(resource_runs(mode, candidate_cpu=1), "improvement")
                # Lower total CPU cannot hide an even larger fall in work.
                self.assert_cpu_status(resource_runs(mode, candidate_cpu=1.5, candidate_work=500), "regression")

    def test_completed_proxy_work_excludes_direct_and_latency_records(self):
        for mode, expected_bytes, expected_packets in (("udp", 1264000, 2000), ("load", 1200000, 1000), ("tcp", 2000, None)):
            with self.subTest(mode=mode):
                records = resource_runs(mode)[0]["records"]
                records.extend([
                    {"type": "UDP_LATENCY_RESULT", "path": "masque", "payload_bytes": 64, "samples": 100},
                    {"type": "UDP_LOAD_LATENCY_RESULT", "path": "masque", "payload_bytes": 1200, "load_rtt_samples": 1000},
                    {"type": "TCP_DOWNLOAD_SUMMARY", "samples": 2},
                ])
                normalized = baseline.normalize_resources(records)
                resource = normalized[0]
                self.assertEqual(resource["completed_payload_bytes"], expected_bytes)
                self.assertEqual(resource["cpu_secs_per_gib"], 2 * 1024**3 / expected_bytes)
                self.assertEqual(resource.get("completed_responses"), expected_packets)
                self.assertEqual(normalized, baseline.normalize_resources(normalized))
                self.assertNotIn("completed_payload_bytes", records[0])

    def test_normalize_each_run_before_aggregation(self):
        runs = resource_runs("load")
        # Median(CPU)/median(work) = 4/100, but median(CPU/work) = .02.
        for run, cpu, work in zip(runs[::2], (2, 4, 100), (100, 10, 10000)):
            run["records"][0]["cpu_secs"] = cpu
            run["records"][1]["rx_packets"] = work
        resource = next(r for r in baseline.aggregate(runs) if r["label"] == "reference" and r["type"] == "SERVER_RESOURCE_RESULT")
        self.assertAlmostEqual(resource["metrics"]["cpu_secs_per_million_responses"]["median"], 20000)

    def test_missing_zero_or_partial_work_is_inconclusive(self):
        for mode in ("udp", "load", "tcp"):
            with self.subTest(mode=mode):
                self.assert_cpu_status(resource_runs(mode, candidate_work=0), "inconclusive", "missing_or_zero_completed_work")
                runs = resource_runs(mode)
                for record in baseline.work_records(runs[-1]["records"]):
                    record.pop("body_bytes" if mode == "tcp" else "rx_packets")
                self.assert_cpu_status(runs, "inconclusive", "incomplete_work_samples")

    def test_absent_traffic_is_not_a_successful_cpu_comparison(self):
        runs = resource_runs()
        for run in runs:
            run["records"] = run["records"][:1]
        self.assert_cpu_status(runs, "inconclusive", "incomparable_workload")

    def test_more_shortfall_cannot_qualify_as_cpu_improvement(self):
        for mode in ("udp", "load"):
            runs = resource_runs(mode, candidate_cpu=1)
            for run in runs:
                if run["label"] == "candidate":
                    baseline.work_records(run["records"])[0]["response_shortfall_pct"] = 5
            results = self.assert_cpu_status(runs, "regression")
            self.assertTrue(all(c["shortfall_increase_pp"] == 5 for c in results))

    def test_cpu_comparison_inherits_direct_control_drift(self):
        for mode in ("udp", "tcp"):
            runs = resource_runs(mode, candidate_cpu=1)
            for run in runs:
                if run["label"] == "candidate":
                    for record in run["records"]:
                        if record.get("path") == "direct":
                            record["app_goodput_gbps"] = 0.7
                        if record["type"] == "DIRECT_TCP_DOWNLOAD_RESULT":
                            record["transfer_mbps"] = 0.7
            results = self.assert_cpu_status(runs, "inconclusive", "direct_control_drift")
            self.assertTrue(all(c["direct_baseline_drift"] for c in results))

    def test_missing_direct_control_is_inconclusive(self):
        runs = resource_runs("tcp")
        for run in runs:
            run["records"] = [r for r in run["records"] if r["type"] != "DIRECT_TCP_DOWNLOAD_RESULT"]
        self.assert_cpu_status(runs, "inconclusive", "missing_direct_control")

    def test_changed_payload_mix_does_not_qualify_as_cpu_improvement(self):
        runs = resource_runs(candidate_cpu=1)
        for run in runs:
            if run["label"] == "candidate":
                baseline.work_records(run["records"])[0]["rx_packets"] *= 2
        self.assert_cpu_status(runs, "inconclusive", "workload_mix_drift")

    def test_noisy_payload_mix_and_changed_connection_count_are_inconclusive(self):
        runs = resource_runs()
        baseline.work_records(runs[-1]["records"])[0]["rx_packets"] *= 2
        self.assert_cpu_status(runs, "inconclusive", "high_workload_mix_variability")
        runs = resource_runs("load")
        for run in runs:
            if run["label"] == "candidate":
                baseline.work_records(run["records"])[0]["connections"] = 16
        self.assert_cpu_status(runs, "inconclusive", "incomparable_workload")

    def test_duplicate_work_and_stale_derived_metrics_cannot_hide_missing_work(self):
        runs = resource_runs("load")
        for run in runs:
            run["records"] = baseline.normalize_resources(run["records"])
        runs[-1]["records"][1]["rx_packets"] = 0
        self.assert_cpu_status(runs, "inconclusive", "incomplete_work_samples")
        runs = resource_runs("load")
        runs[-1]["records"].append(dict(runs[-1]["records"][1]))
        self.assert_cpu_status(runs, "inconclusive", "incomplete_work_samples")

    def test_missing_quality_or_direct_samples_are_inconclusive(self):
        runs = resource_runs("load")
        baseline.work_records(runs[-1]["records"])[0].pop("response_shortfall_pct")
        self.assert_cpu_status(runs, "inconclusive", "incomplete_work_samples")
        runs = resource_runs()
        direct = next(r for r in runs[-1]["records"] if r.get("path") == "direct")
        direct.pop("app_goodput_gbps")
        self.assert_cpu_status(runs, "inconclusive", "incomplete_direct_control")

    def test_changed_rate_setting_is_inconclusive(self):
        runs = resource_runs("load")
        for run in runs:
            baseline.work_records(run["records"])[0]["requested_pps_per_connection"] = 1000 if run["label"] == "reference" else 2000
        self.assert_cpu_status(runs, "inconclusive", "incomparable_workload")

    def test_active_stream_topology_must_match_even_when_opened_streams_match(self):
        for candidate_active in (1, None):
            with self.subTest(candidate_active=candidate_active):
                runs = resource_runs("load", candidate_cpu=1)
                for run in runs:
                    load = baseline.work_records(run["records"])[0]
                    load.update(transport="http3", streams_per_connection=64)
                    if run["label"] == "reference":
                        load["active_streams_per_connection"] = 64
                    elif candidate_active is not None:
                        load["active_streams_per_connection"] = candidate_active
                self.assert_cpu_status(runs, "inconclusive", "incomparable_workload")

    def test_matching_active_stream_topology_preserves_efficiency_comparison(self):
        runs = resource_runs("load", candidate_cpu=4, candidate_work=2000)
        for run in runs:
            load = baseline.work_records(run["records"])[0]
            load.update(transport="http3", streams_per_connection=64,
                        active_streams_per_connection=1, requested_pps_per_connection=20000)
        self.assert_cpu_status(runs, "unchanged")

    def test_load_phase_markers_do_not_become_completed_work(self):
        records = baseline.parse_records(
            "LOAD_PHASE phase=measurement_start\n"
            "LOAD_RESULT transport=http3 connections=1 established=1 "
            "streams_per_connection=64 active_streams_per_connection=1 "
            "requested_pps_per_connection=20000 payload_bytes=1200 rx_packets=1000\n"
            "LOAD_PHASE phase=measurement_end\n"
            "SERVER_RESOURCE_RESULT cpu_secs=2 peak_rss_bytes=1024\n"
        )
        self.assertEqual(len(records), 2)
        resource = baseline.normalize_resources(records)[1]
        self.assertEqual(resource["completed_responses"], 1000)
        self.assertEqual(resource["completed_payload_bytes"], 1200000)

    def test_one_round_and_noisy_normalized_cpu_are_inconclusive(self):
        self.assert_cpu_status(resource_runs(rounds=1), "inconclusive", "insufficient_samples")
        runs = resource_runs()
        runs[-1]["records"][0]["cpu_secs"] = 20
        self.assert_cpu_status(runs, "inconclusive", "high_variability")

    def test_paired_cpu_gate_accounts_for_shared_direct_and_mix_drift(self):
        runs = resource_runs("udp", rounds=5)
        for round_index, (direct_speed, small_pkts, cpu) in enumerate([
            (1.0, 1000, 2.0), (0.55, 500, 1.5), (1.1, 1200, 2.2), (0.75, 800, 1.8), (0.95, 1000, 2.0)
        ]):
            for run in runs:
                if run["round"] != round_index:
                    continue
                run["records"][0]["cpu_secs"] = cpu
                for record in run["records"]:
                    if record.get("path") == "direct":
                        record["app_goodput_gbps"] = direct_speed
                    if record.get("path") == "masque" and record.get("payload_bytes") == 64:
                        record["rx_packets"] = small_pkts
        range_results = self.comparisons(runs)
        self.assertTrue(all(r["status"] == "inconclusive" for r in range_results))
        self.assertIn("high_direct_control_variability", range_results[0]["inconclusive_reasons"])
        self.assertIn("high_workload_mix_variability", range_results[0]["inconclusive_reasons"])

        paired_results = [
            c for c in baseline.compare_paired(runs, baseline.aggregate(runs), 10, 1)
            if c["metric"].startswith("cpu_secs_per_")
        ]
        self.assertTrue(paired_results)
        for result in paired_results:
            self.assertEqual(result["status"], "unchanged", result)

        # Transient direct outlier in 1 of 5 rounds still passes the paired CPU gate.
        runs_with_transient = [
            {**run, "records": [dict(record) for record in run["records"]]} for run in runs
        ]
        for record in runs_with_transient[-1]["records"]:
            if record.get("path") == "direct":
                record["app_goodput_gbps"] *= 0.6
        transient_paired = [
            c for c in baseline.compare_paired(runs_with_transient, baseline.aggregate(runs_with_transient), 10, 1)
            if c["metric"].startswith("cpu_secs_per_")
        ]
        for result in transient_paired:
            self.assertEqual(result["status"], "unchanged", result)
            self.assertFalse(result["direct_baseline_drift"])

        # Systematic paired direct drift across a majority of rounds blocks attribution.
        for run in runs:
            if run["label"] == "candidate" and run["round"] >= 2:
                for record in run["records"]:
                    if record.get("path") == "direct":
                        record["app_goodput_gbps"] *= 0.6
        systematic = [
            c for c in baseline.compare_paired(runs, baseline.aggregate(runs), 10, 1)
            if c["metric"].startswith("cpu_secs_per_")
        ]
        for result in systematic:
            self.assertEqual(result["status"], "inconclusive", result)
            self.assertTrue(result["direct_baseline_drift"])
            self.assertIn("direct_control_drift", result["inconclusive_reasons"])

    def test_sub_25us_loopback_direct_rtt_jitter_does_not_trigger_false_drift(self):
        def latency_runs(before_us, after_us):
            runs = []
            for round_number in range(5):
                for label, direct_rtt in (("reference", before_us), ("candidate", after_us)):
                    runs.append({"round": round_number + 1, "case": "udp-h3", "label": label, "records": [
                        {"type": "UDP_LATENCY_RESULT", "transport": "http3", "path": "masque",
                         "payload_bytes": 64, "rtt_p95_us": 120.0, "rtt_p99_us": 150.0, "response_shortfall_pct": 0},
                        {"type": "UDP_LATENCY_RESULT", "transport": "http3", "path": "direct",
                         "payload_bytes": 64, "rtt_p95_us": direct_rtt, "rtt_p99_us": direct_rtt + 2.0,
                         "response_shortfall_pct": 0},
                    ]})
            return runs

        jitter = latency_runs(15.0, 19.0)  # +26.7%, +4 us (< 25 us floor)
        for mode_results in (
            baseline.compare(baseline.aggregate(jitter), 10, 1),
            baseline.compare_paired(jitter, baseline.aggregate(jitter), 10, 1),
        ):
            self.assertTrue(mode_results)
            for row in mode_results:
                self.assertEqual(row["status"], "unchanged", row)
                self.assertFalse(row["direct_baseline_drift"])

        for before_us, after_us in ((15.0, 50.0), (1000.0, 1200.0)):
            drifted = latency_runs(before_us, after_us)
            for mode_results in (
                baseline.compare(baseline.aggregate(drifted), 10, 1),
                baseline.compare_paired(drifted, baseline.aggregate(drifted), 10, 1),
            ):
                for row in mode_results:
                    self.assertEqual(row["status"], "inconclusive", row)
                    self.assertTrue(row["direct_baseline_drift"])
                    self.assertIn("direct_control_drift", row["inconclusive_reasons"])


class ProcessAccountingTests(unittest.TestCase):
    def command(self, directory, code):
        return [sys.executable, str(ROOT / "scripts/bench-process.py"),
                "--pid-file", str(directory / "pid"), "--result-file", str(directory / "result"),
                "--", sys.executable, "-c", code]

    def test_exit_status_and_server_only_resource_usage_are_retained(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            result = subprocess.run(self.command(directory, "import sys; sum(range(100000)); sys.exit(7)"), capture_output=True)
            self.assertEqual(result.returncode, 7)
            record, = baseline.parse_records((directory / "result").read_text())
            self.assertGreater(record["cpu_secs"], 0)
            self.assertGreater(record["peak_rss_bytes"], 0)
            self.assertGreater(record["wall_secs"], 0)

    def test_termination_reaps_the_server_and_still_writes_resources(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            process = subprocess.Popen(self.command(directory, "import time; time.sleep(30)"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 5
                while not (directory / "pid").exists() or not (directory / "pid").stat().st_size:
                    if time.monotonic() > deadline:
                        self.fail("server wrapper did not start")
                    time.sleep(0.01)
                child = int((directory / "pid").read_text())
                process.send_signal(signal.SIGTERM)
                self.assertEqual(process.wait(timeout=5), 128 + signal.SIGTERM)
                self.assertEqual(len(baseline.parse_records((directory / "result").read_text())), 1)
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    unittest.main()
