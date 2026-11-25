use crate::config::{
    AuthMode, AuthSection, ClientEntry, ListenerSection, ListenerTransport, ServerConfig,
};

#[test]
fn connect_ip_capability_requires_usable_configuration_and_tun() {
    let mut config = ServerConfig::default();
    assert!(super::connect_ip_capability(&config, true));
    assert!(!super::connect_ip_capability(&config, false));
    config.ip_proxy.enabled = false;
    assert!(!super::connect_ip_capability(&config, true));
    config.ip_proxy.enabled = true;
    config.ip_proxy.connect_protocols.clear();
    assert!(!super::connect_ip_capability(&config, true));
    config.ip_proxy.connect_protocols.push(String::new());
    assert!(!super::connect_ip_capability(&config, true));
    config.ip_proxy.connect_protocols = vec!["connect-udp".into()];
    assert!(!super::connect_ip_capability(&config, true));
    config.udp_proxy.enabled = false;
    assert!(super::connect_ip_capability(&config, true));
    config.ip_proxy.connect_protocols = vec!["connect-ip".into()];
    config.ip_proxy.ipv4_pool.clear();
    assert!(super::connect_ip_capability(&config, true));
    config.ip_proxy.ipv6_pool.clear();
    assert!(!super::connect_ip_capability(&config, true));
    config.ip_proxy.ipv4_pool = "10.89.0.0/24".into();
    assert!(super::connect_ip_capability(&config, true));
}

#[test]
fn tun_startup_failure_is_optional_unless_required() {
    for required in [false, true] {
        assert_eq!(
            crate::server::tun_dispatch::finish_tun_setup(required, Ok(7)).unwrap(),
            Some(7)
        );
        let result = crate::server::tun_dispatch::finish_tun_setup::<()>(
            required,
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "synthetic TUN denial",
            )),
        );
        if required {
            let error = format!("{:#}", result.unwrap_err());
            assert!(error.contains("ip_proxy.require_tun"));
            assert!(error.contains("synthetic TUN denial"));
        } else {
            assert!(result.unwrap().is_none());
        }
    }
}

#[test]
fn disabled_ip_proxy_never_requires_a_tun() {
    let mut config = ServerConfig::default();
    config.ip_proxy.enabled = false;
    config.ip_proxy.require_tun = true;
    // Prove the disabled path does not even parse the pool or create a device.
    config.ip_proxy.ipv4_pool = "unused invalid pool".into();
    assert!(super::build_tun(&config).unwrap().is_none());
}

fn invalid_roster_entry() -> ClientEntry {
    ClientEntry {
        name: "unused".into(),
        public_key: "not-a-public-key".into(),
        ipv4: Some("not-an-ip".into()),
        ipv6: None,
    }
}

fn config_with(listeners: Vec<ListenerSection>) -> ServerConfig {
    ServerConfig {
        listeners,
        ..Default::default()
    }
}

fn listener(addr: &str, mode: AuthMode) -> ListenerSection {
    ListenerSection {
        listen_addr: addr.parse().unwrap(),
        transport: ListenerTransport::Http3,
        shards: 1,
        max_datagram_size: None,
        tcp_targets: None,
        udp_targets: None,
        auth: AuthSection {
            enabled: true,
            mode,
            stealth: false,
            username: "alice".into(),
            password_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".into(),
            users: Vec::new(),
        },
    }
}

#[test]
fn roster_is_not_parsed_outside_client_certificate_mode() {
    let mut config = ServerConfig::default();
    config.clients.push(invalid_roster_entry());
    assert!(
        super::active_client_registry(&config, false)
            .unwrap()
            .is_empty()
    );

    config.listeners[0].auth.enabled = false;
    config.listeners[0].auth.mode = AuthMode::ClientCert;
    assert!(!super::any_client_cert_listener(&config));
    assert!(
        super::active_client_registry(&config, false)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn active_client_certificate_roster_is_fail_closed() {
    let mut config = ServerConfig::default();
    config.listeners[0].auth.mode = AuthMode::ClientCert;
    assert!(super::active_client_registry(&config, true).is_err());

    config.clients.push(invalid_roster_entry());
    assert!(super::active_client_registry(&config, true).is_err());
}

#[test]
fn one_certificate_listener_is_enough_to_activate_the_roster() {
    let mut config = config_with(vec![
        listener("0.0.0.0:443", AuthMode::Basic),
        listener("0.0.0.0:4443", AuthMode::ClientCert),
    ]);
    assert!(super::any_client_cert_listener(&config));
    assert!(super::active_client_registry(&config, true).is_err());

    config.listeners = vec![listener("0.0.0.0:443", AuthMode::Basic)];
    assert!(!super::any_client_cert_listener(&config));
}

#[test]
fn configuration_reload_uses_tls_auth_and_ip_proxy_state_from_startup() {
    let path = std::path::PathBuf::from("masque.toml");
    let mut config = ServerConfig::default();

    let reload = super::config_reload_settings(&config, Some(path.clone())).unwrap();
    assert!(!reload.client_cert_enabled);
    assert_eq!(reload.tls, config.tls);

    config.listeners[0].auth.mode = AuthMode::ClientCert;
    config.ip_proxy.enabled = false;
    let reload = super::config_reload_settings(&config, Some(path.clone())).unwrap();
    assert_eq!(reload.path, path);
    assert!(reload.client_cert_enabled);
    assert!(!reload.ip_proxy_enabled);

    let config = config_with(vec![
        listener("0.0.0.0:443", AuthMode::Basic),
        listener("0.0.0.0:4443", AuthMode::ClientCert),
    ]);
    let reload = super::config_reload_settings(&config, Some(path.clone())).unwrap();
    assert!(reload.client_cert_enabled);

    assert!(super::config_reload_settings(&config, None).is_none());
}

#[test]
fn a_configuration_without_listeners_is_rejected() {
    let mut config = ServerConfig::default();
    config.listeners.clear();
    assert!(super::plan_listeners(&config).is_err());
}

#[test]
fn observability_is_restricted_to_loopback() {
    for allowed in ["127.0.0.1:9090", "[::1]:9090", "[::ffff:127.0.0.1]:9090"] {
        assert!(super::is_loopback(
            allowed.parse::<std::net::SocketAddr>().unwrap().ip()
        ));
    }
    for denied in ["0.0.0.0:9090", "192.0.2.1:9090", "[::]:9090"] {
        assert!(!super::is_loopback(
            denied.parse::<std::net::SocketAddr>().unwrap().ip()
        ));
    }

    let mut config = ServerConfig::default();
    config.observability.listen_addr = Some("0.0.0.0:9090".parse().unwrap());
    let error = match super::validate_server_config(&config) {
        Ok(_) => panic!("a public observability address must be rejected"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("must use a loopback address"), "{error}");
}

#[test]
fn admission_limits_and_retry_settings_are_bounded() {
    let mut config = ServerConfig::default();

    config.server.max_connections_per_ip = 0;
    let error = match super::validate_server_config(&config) {
        Ok(_) => panic!("zero per-source connection limit must be rejected"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("max_connections_per_ip"));
    config.server.max_connections_per_ip = 64;

    config.server.max_pending_auth_per_ip = super::MAX_PENDING_AUTH_GLOBAL + 1;
    let error = match super::validate_server_config(&config) {
        Ok(_) => panic!("oversized per-source auth limit must be rejected"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("max_pending_auth_per_ip"));
    config.server.max_pending_auth_per_ip = 8;

    config.quic.retry_connection_threshold = 0;
    let error = match super::validate_server_config(&config) {
        Ok(_) => panic!("zero Retry threshold must be rejected"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("retry_connection_threshold"));
    config.quic.retry_connection_threshold = 64;

    config.quic.retry_token_ttl_secs = 301;
    let error = match super::validate_server_config(&config) {
        Ok(_) => panic!("oversized Retry token lifetime must be rejected"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("retry_token_ttl_secs"));
}

#[test]
fn attacker_controlled_protocol_credit_has_configuration_ceilings() {
    let mut config = ServerConfig::default();
    config.listeners[0].auth.enabled = false;
    let error = |config: &ServerConfig| match super::validate_server_config(config) {
        Ok(_) => panic!("oversized resource configuration must be rejected"),
        Err(error) => error.to_string(),
    };

    config.server.max_connections = super::MAX_CONFIGURED_CONNECTIONS + 1;
    let message = error(&config);
    assert!(message.contains("max_connections"), "{message}");
    config.server.max_connections = 10_000;

    config.server.max_tunnels_per_connection = super::MAX_TUNNELS_PER_CONNECTION + 1;
    let message = error(&config);
    assert!(message.contains("max_tunnels_per_connection"), "{message}");
    config.server.max_tunnels_per_connection = 100;

    config.quic.initial_max_streams_bidi = super::MAX_QUIC_STREAMS_BIDI + 1;
    let message = error(&config);
    assert!(message.contains("initial_max_streams_bidi"), "{message}");
    config.quic.initial_max_streams_bidi = 128;

    config.quic.dgram_recv_queue_len = super::MAX_QUIC_DATAGRAM_QUEUE_LEN + 1;
    let message = error(&config);
    assert!(message.contains("dgram_recv_queue_len"), "{message}");
    config.quic.dgram_recv_queue_len = 2_048;

    config.quic.max_connection_window = super::MAX_QUIC_CONNECTION_WINDOW + 1;
    let message = error(&config);
    assert!(message.contains("max_connection_window"), "{message}");
    config.quic.max_connection_window = 24 * 1024 * 1024;

    config.http2.max_concurrent_streams = super::MAX_HTTP2_CONCURRENT_STREAMS + 1;
    let message = error(&config);
    assert!(message.contains("max_concurrent_streams"), "{message}");
    config.http2.max_concurrent_streams = 128;

    config.http2.initial_connection_window = super::MAX_HTTP2_CONNECTION_WINDOW + 1;
    let message = error(&config);
    assert!(message.contains("initial_connection_window"), "{message}");
}

#[test]
fn target_setup_timeouts_are_bounded() {
    let mut config = ServerConfig::default();

    config.tcp_proxy.connect_timeout_secs = 0;
    let error = match super::validate_server_config(&config) {
        Ok(_) => panic!("zero TCP setup timeout must be rejected"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("tcp_proxy.connect_timeout_secs"));

    config.tcp_proxy.connect_timeout_secs = 10;
    config.udp_proxy.connect_timeout_secs = 301;
    let error = match super::validate_server_config(&config) {
        Ok(_) => panic!("oversized UDP setup timeout must be rejected"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("udp_proxy.connect_timeout_secs"));
}

#[test]
fn a_plan_resolves_each_listener_independently() {
    let config = config_with(vec![
        listener("127.0.0.1:8443", AuthMode::Basic),
        listener("127.0.0.1:8444", AuthMode::ClientCert),
    ]);

    let plans = super::plan_listeners(&config).unwrap();
    assert_eq!(plans.len(), 2);
    for plan in &plans {
        assert_eq!(plan.listener.shards, 1);
    }
    assert!(plans[0].listener.auth.basic_enabled());
    assert!(plans[1].listener.auth.client_cert_enabled());
    assert_eq!(
        plans[1].listener.listen_addr,
        "127.0.0.1:8444".parse::<std::net::SocketAddr>().unwrap()
    );
}

#[test]
fn listener_datagram_size_overrides_only_its_http3_socket() {
    let mut relay = listener("127.0.0.1:8443", AuthMode::Basic);
    relay.max_datagram_size = Some(1200);
    let direct = listener("127.0.0.1:8444", AuthMode::Basic);
    let config = config_with(vec![relay, direct]);

    let plans = super::plan_listeners(&config).unwrap();
    assert_eq!(
        plans[0]
            .listener
            .effective_quic_max_datagram_size(config.quic.max_datagram_size),
        1200
    );
    assert_eq!(
        plans[1]
            .listener
            .effective_quic_max_datagram_size(config.quic.max_datagram_size),
        1350
    );
}

#[test]
fn listener_datagram_size_is_bounded_and_http3_only() {
    for invalid in [
        quiche::MIN_CLIENT_INITIAL_LEN - 1,
        super::MAX_DATAGRAM_SIZE + 1,
    ] {
        let mut http3 = listener("127.0.0.1:8443", AuthMode::Basic);
        http3.auth.enabled = false;
        http3.max_datagram_size = Some(invalid);
        let error = match super::validate_server_config(&config_with(vec![http3])) {
            Ok(_) => panic!("invalid listener datagram size was accepted"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("max_datagram_size"), "{error}");
    }

    let mut http2 = listener("127.0.0.1:8443", AuthMode::Basic);
    http2.auth.enabled = false;
    http2.transport = ListenerTransport::Http2;
    http2.max_datagram_size = Some(1200);
    let error = match super::validate_server_config(&config_with(vec![http2])) {
        Ok(_) => panic!("HTTP/2 listener accepted a QUIC-only override"),
        Err(error) => error.to_string(),
    };
    assert!(error.contains("HTTP/3-only"), "{error}");
}

#[test]
fn two_listeners_cannot_share_an_address() {
    let config = config_with(vec![
        listener("0.0.0.0:443", AuthMode::Basic),
        listener("0.0.0.0:443", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&config).is_err());
}

#[test]
fn http2_and_http3_may_share_a_numeric_address() {
    let mut http3 = listener("127.0.0.1:8443", AuthMode::Basic);
    http3.transport = ListenerTransport::Http3;
    let mut http2 = listener("127.0.0.1:8443", AuthMode::Basic);
    http2.transport = ListenerTransport::Http2;
    let config = config_with(vec![http3, http2]);

    assert!(super::plan_listeners(&config).is_ok());
}

#[test]
fn http2_listener_rejects_quic_sharding() {
    let mut http2 = listener("127.0.0.1:8443", AuthMode::Basic);
    http2.transport = ListenerTransport::Http2;
    http2.shards = 2;
    let config = config_with(vec![http2]);

    let error = match super::plan_listeners(&config) {
        Ok(_) => panic!("HTTP/2 sharding should be rejected"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("HTTP/2 listener"));
}

#[test]
fn wildcard_listeners_cannot_overlap_a_specific_address() {
    let config = config_with(vec![
        listener("0.0.0.0:443", AuthMode::Basic),
        listener("127.0.0.1:443", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&config).is_err());
}

#[test]
fn the_ipv6_wildcard_is_assumed_to_claim_ipv4() {
    let config = config_with(vec![
        listener("[::]:443", AuthMode::Basic),
        listener("0.0.0.0:443", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&config).is_err());

    for pair in [
        ["0.0.0.0:443", "0.0.0.0:4443"],
        ["127.0.0.1:443", "127.0.0.2:443"],
        ["[::1]:443", "0.0.0.0:443"],
    ] {
        let config = config_with(vec![
            listener(pair[0], AuthMode::Basic),
            listener(pair[1], AuthMode::ClientCert),
        ]);
        assert!(
            super::plan_listeners(&config).is_ok(),
            "{pair:?} do not contend for the same packets"
        );
    }
}

#[test]
fn ipv4_mapped_addresses_are_compared_as_ipv4() {
    for pair in [
        ["127.0.0.1:443", "[::ffff:127.0.0.1]:443"],
        ["[::ffff:0.0.0.0]:443", "127.0.0.1:443"],
        ["[::ffff:127.0.0.1]:443", "0.0.0.0:443"],
    ] {
        let config = config_with(vec![
            listener(pair[0], AuthMode::Basic),
            listener(pair[1], AuthMode::ClientCert),
        ]);
        assert!(
            super::plan_listeners(&config).is_err(),
            "{pair:?} name the same interface"
        );
    }

    let config = config_with(vec![
        listener("127.0.0.1:443", AuthMode::Basic),
        listener("[::1]:443", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&config).is_ok());
}

#[test]
fn native_ipv6_scope_ids_remain_distinct() {
    let config = config_with(vec![
        listener("[fe80::1%2]:443", AuthMode::Basic),
        listener("[fe80::1%3]:443", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&config).is_ok());

    let same_scope = config_with(vec![
        listener("[fe80::1%2]:443", AuthMode::Basic),
        listener("[fe80::1%2]:443", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&same_scope).is_err());

    let scoped_loopback = config_with(vec![
        listener("[::1%2]:443", AuthMode::Basic),
        listener("[::1%3]:443", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&scoped_loopback).is_err());
}

#[test]
fn listeners_may_both_ask_for_an_ephemeral_port() {
    let config = config_with(vec![
        listener("127.0.0.1:0", AuthMode::Basic),
        listener("127.0.0.1:0", AuthMode::ClientCert),
    ]);
    assert!(super::plan_listeners(&config).is_ok());
}

#[test]
fn an_address_conflict_is_described_by_its_kind() {
    let cases = [
        (
            "0.0.0.0:443",
            "0.0.0.0:443",
            "two listeners are configured for",
        ),
        (
            "127.0.0.1:443",
            "[::ffff:127.0.0.1]:443",
            "are the same address written two ways",
        ),
        (
            "0.0.0.0:443",
            "127.0.0.1:443",
            "overlap; a wildcard address",
        ),
    ];

    for (first, second, expected) in cases {
        let config = config_with(vec![
            listener(first, AuthMode::Basic),
            listener(second, AuthMode::ClientCert),
        ]);
        let error = match super::plan_listeners(&config) {
            Ok(_) => panic!("{first} and {second} contend and must be refused"),
            Err(error) => error.to_string(),
        };
        assert!(
            error.contains(expected),
            "{first} vs {second}: expected {expected:?}, got {error:?}"
        );
    }
}

#[test]
fn automatic_sharding_is_rejected_for_multiple_listeners() {
    let mut config = ServerConfig::default();
    let mut listeners = vec![
        listener("0.0.0.0:443", AuthMode::Basic),
        listener("0.0.0.0:4443", AuthMode::ClientCert),
    ];
    listeners[0].shards = 0;
    config.listeners = listeners;
    assert!(super::plan_listeners(&config).is_err());

    config.listeners.truncate(1);
    assert!(super::plan_listeners(&config).is_ok());
}

#[test]
fn the_shard_cap_applies_to_the_server_total() {
    let mut config = ServerConfig::default();
    let mut first = listener("0.0.0.0:443", AuthMode::Basic);
    let mut second = listener("0.0.0.0:4443", AuthMode::Basic);
    first.shards = super::MAX_SHARDS;
    second.shards = 1;
    config.listeners = vec![first, second];

    assert!(super::plan_listeners(&config).is_err());
}

#[test]
fn default_cc_algorithm_is_known_to_quiche() {
    let defaults = ServerConfig::default();
    let mut quic_config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    quic_config
        .set_cc_algorithm_name(&defaults.quic.cc_algorithm)
        .expect("default cc_algorithm must be accepted by quiche");
}

#[test]
fn default_flow_control_windows_are_consistent() {
    let quic = ServerConfig::default().quic;
    assert!(quic.max_connection_window >= quic.initial_max_data);
    assert!(quic.max_stream_window >= quic.initial_max_stream_data);
}

#[test]
fn sharding_is_off_by_default() {
    assert_eq!(ServerConfig::default().listeners[0].shards, 1);
    assert_eq!(super::resolve_shard_count(1), 1);
}

#[test]
fn explicit_shard_count_is_capped() {
    assert_eq!(super::resolve_shard_count(4), 4);
    assert_eq!(
        super::resolve_shard_count(usize::MAX),
        super::MAX_SHARDS,
        "a huge configured value must not fan out without bound"
    );
}

#[test]
fn auth_concurrency_is_bounded_by_cores_and_shards() {
    let cores = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .max(2);
    for shards in [1_usize, 2, 4, 32] {
        let permits = super::auth_concurrency(shards);
        assert!(permits >= 1, "every shard needs to make progress");
        assert!(
            permits <= cores,
            "shards={shards}: {permits} verifications would oversubscribe {cores} cores"
        );
        assert!(permits <= shards * 2);
    }

    assert_eq!(super::auth_concurrency(0), 1);
}

#[test]
fn certificate_shards_do_not_enlarge_the_verification_budget() {
    let config = config_with(vec![
        listener("0.0.0.0:443", AuthMode::Basic),
        listener("0.0.0.0:4443", AuthMode::ClientCert),
    ]);
    let plans = super::plan_listeners(&config).unwrap();

    let total_shards: usize = plans.iter().map(|plan| plan.listener.shards).sum();
    assert_eq!(total_shards, 2);
    assert_eq!(super::basic_shard_count(&plans), 1);

    assert_eq!(super::auth_concurrency(super::basic_shard_count(&plans)), 2);

    let certs_only = config_with(vec![listener("0.0.0.0:4443", AuthMode::ClientCert)]);
    let plans = super::plan_listeners(&certs_only).unwrap();
    assert_eq!(super::basic_shard_count(&plans), 0);
    assert_eq!(super::auth_concurrency(0), 1);
}

#[test]
fn automatic_shard_count_is_within_bounds() {
    let shards = super::resolve_shard_count(0);
    assert!(shards >= 1);
    assert!(shards <= super::MAX_SHARDS);
    if !cfg!(target_os = "linux") {
        assert_eq!(shards, 1, "sharding needs SO_REUSEPORT, so Linux only");
    }
}
