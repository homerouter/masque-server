//! Fast repository, asset, and CLI contract tests combined in one binary.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

#[path = "support/mod.rs"]
mod support;

#[test]
fn docker_build_contexts_include_every_workspace_tool() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let manifest: toml::Value = toml::from_str(&manifest).unwrap();
    let members = manifest["workspace"]["members"].as_array().unwrap();
    let toolchain = std::fs::read_to_string(root.join("rust-toolchain.toml")).unwrap();
    let toolchain: toml::Value = toml::from_str(&toolchain).unwrap();
    let channel = toolchain["toolchain"]["channel"].as_str().unwrap();
    let expected_builder = format!("FROM rust:{channel}-bookworm AS builder");

    for dockerfile_path in ["Dockerfile", "tests/e2e/client.Dockerfile"] {
        let dockerfile = std::fs::read_to_string(root.join(dockerfile_path)).unwrap();
        assert!(
            dockerfile
                .lines()
                .any(|line| line.trim() == expected_builder),
            "{dockerfile_path} must match rust-toolchain.toml channel {channel}"
        );
        let (dependency_stage, source_stage) = dockerfile
            .split_once("# Copy real source and build.")
            .unwrap();
        assert!(
            dependency_stage.contains("target/release/deps/libmasque*"),
            "{dockerfile_path} must clean stub libmasque* artifacts"
        );

        for member in members.iter().filter_map(toml::Value::as_str) {
            if member == "." {
                continue;
            }

            let manifest_copy = format!("COPY {member}/Cargo.toml {member}/Cargo.toml");
            assert!(
                dependency_stage
                    .lines()
                    .any(|line| line.trim() == manifest_copy),
                "{dockerfile_path} does not copy the {member} manifest before building"
            );

            let source_copy = format!("COPY {member}/ {member}/");
            let copied_in_source = source_stage.lines().any(|line| line.trim() == source_copy);
            if dockerfile_path == "Dockerfile" {
                let expect_copy = member.starts_with("crates/");
                assert_eq!(
                    copied_in_source, expect_copy,
                    "Dockerfile source stage expectation mismatch for {member}"
                );
            } else {
                let expect_copy = member.starts_with("crates/") || member == "tools/masque-e2e";
                assert_eq!(
                    copied_in_source, expect_copy,
                    "{dockerfile_path} source stage expectation mismatch for {member}"
                );
            }
        }

        if dockerfile_path == "Dockerfile" {
            assert!(
                source_stage
                    .lines()
                    .any(|line| line.trim() == "COPY src/ src/"),
                "Dockerfile must copy src/ in source stage"
            );
            assert!(
                !source_stage
                    .lines()
                    .any(|line| line.trim() == "COPY benches/ benches/"),
                "Dockerfile must not copy benches/ into server image"
            );
        }
    }
}

#[test]
fn grafana_dashboard_is_valid_json_with_unique_panel_ids() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text =
        std::fs::read_to_string(root.join("deploy/monitoring/grafana-dashboard.json")).unwrap();
    let dashboard: serde_json::Value = serde_json::from_str(&text).unwrap();

    assert_eq!(dashboard["uid"], "masque-server");
    let panels = dashboard["panels"].as_array().unwrap();
    assert!(panels.len() >= 10);
    let mut ids: Vec<u64> = panels
        .iter()
        .map(|panel| panel["id"].as_u64().unwrap())
        .collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), panels.len(), "panel IDs must be unique");
}

fn collect_metric_names(text: &str) -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(offset) = text[i..].find("masque_") {
        let start = i + offset;
        let mut end = start + "masque_".len();
        while end < bytes.len()
            && (bytes[end].is_ascii_lowercase()
                || bytes[end].is_ascii_digit()
                || bytes[end] == b'_')
        {
            end += 1;
        }
        names.insert(text[start..end].to_string());
        i = end;
    }
    names
}

#[test]
fn monitoring_assets_reference_exported_metric_names() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dashboard =
        std::fs::read_to_string(root.join("deploy/monitoring/grafana-dashboard.json")).unwrap();
    let alerts =
        std::fs::read_to_string(root.join("deploy/monitoring/prometheus-rules.yml")).unwrap();
    let metrics_source = std::fs::read_to_string(root.join("src/metrics.rs")).unwrap();
    let exported = collect_metric_names(&metrics_source);

    for metric in [
        "masque_server_ready",
        "masque_connections_active",
        "masque_connections_active_max",
        "masque_quic_receive_bytes_total",
        "masque_quic_send_bytes_total",
        "masque_quic_retries_total",
        "masque_quic_path_migrations_rejected_total",
        "masque_quic_cross_shard_forwarded_packets_total",
        "masque_tcp_relay_bytes_total",
        "masque_tcp_relay_batches_total",
        "masque_event_loop_lag_seconds",
        "masque_event_loop_lag_max_seconds",
        "masque_shard_heartbeat_age_seconds",
        "masque_tunnels_active",
        "masque_tunnels_active_max",
        "masque_auth_attempts_total",
        "masque_auth_cache_hits_total",
        "masque_auth_coalesced_total",
        "masque_auth_argon2_total",
        "masque_auth_pending",
        "masque_auth_pending_max",
        "masque_tls_reloads_total",
        "masque_roster_reloads_total",
        "masque_connect_ip_ready",
        "masque_packets_dropped_total",
    ] {
        assert!(dashboard.contains(metric), "dashboard omits {metric}");
    }
    for metric in [
        "masque_server_ready",
        "masque_connections_rejected_total",
        "masque_auth_attempts_total",
        "masque_packets_dropped_total",
        "masque_forced_shutdowns_total",
        "masque_shard_heartbeat_age_seconds",
        "masque_event_loop_lag_seconds",
        "masque_connect_ip_enabled",
        "masque_connect_ip_ready",
        "masque_tls_reloads_total",
        "masque_roster_reloads_total",
    ] {
        assert!(alerts.contains(metric), "alert rules omit {metric}");
    }

    for high_water_mark in [
        "masque_connections_active_max",
        "masque_tunnels_active_max",
        "masque_auth_pending_max",
    ] {
        assert!(
            !alerts.contains(high_water_mark),
            "{high_water_mark} measures observed demand, so it cannot bound utilization alerts"
        );
    }

    for (asset, content) in [
        ("grafana-dashboard.json", dashboard.as_str()),
        ("prometheus-rules.yml", alerts.as_str()),
    ] {
        for metric in collect_metric_names(content) {
            if metric == "masque_server" {
                continue;
            }
            assert!(
                exported.contains(&metric),
                "{asset} references unknown metric {metric}"
            );
        }
    }
}

#[test]
fn release_packager_includes_operational_assets() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let script = std::fs::read_to_string(root.join("scripts/package-linux.sh")).unwrap();
    assert!(script.contains("monitoring/prometheus-rules.yml"));
    assert!(script.contains("monitoring/grafana-dashboard.json"));
    assert!(script.contains("bin/masque-probe"));
    assert!(script.contains("maintenance/masque-maintain"));
    assert!(script.contains("maintenance/install-latest.sh"));
}

fn run_client_config(args: &[&str], password: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_masque-server"))
        .arg("client-config")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(password).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn client_config_writes_a_private_json_file() {
    let dir = support::TempDir::new("masque-client-config");
    let path = dir.join("basic.json");
    let output = run_client_config(
        &[
            "json",
            "--endpoint",
            "proxy.example:8449",
            "--username",
            "alice",
            "--name",
            "phone",
            "--out",
            path.to_str().unwrap(),
        ],
        b"secret, with spaces\n",
    );
    assert!(
        output.status.success(),
        "client-config failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("secret"));
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(data["name"], "phone");
    assert_eq!(data["endpoint"], "proxy.example:8449");
    assert_eq!(data["transport"], "http3");
    assert_eq!(data["username"], "alice");
    assert_eq!(data["password"], "secret, with spaces");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn client_config_refuses_to_replace_an_existing_file() {
    let dir = support::TempDir::new("masque-client-config");
    let path = dir.join("existing.conf");
    std::fs::write(&path, "keep me").unwrap();
    let output = run_client_config(
        &[
            "json",
            "--endpoint",
            "proxy.example:8449",
            "--username",
            "alice",
            "--out",
            path.to_str().unwrap(),
        ],
        b"secret\n",
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("refusing to overwrite"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep me");
}

#[test]
fn client_config_stdout_is_explicitly_marked_as_secret() {
    let output = run_client_config(
        &[
            "json",
            "--endpoint",
            "[2001:db8::1]:443",
            "--username",
            "alice",
        ],
        b"secret\n",
    );
    assert!(output.status.success());
    let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(data["endpoint"], "[2001:db8::1]:443");
    assert_eq!(data["password"], "secret");
    assert!(String::from_utf8_lossy(&output.stderr).contains("plaintext password"));
}
