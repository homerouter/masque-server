use std::ffi::OsStr;
use std::process::Command;

fn assert_invalid_flag(value: &OsStr) {
    for transport in ["http2", "http3"] {
        let output = Command::new(env!("CARGO_BIN_EXE_masque-e2e"))
            .args([
                "--transport",
                transport,
                "--server",
                "127.0.0.1:0",
                "bench-tcp",
            ])
            .env_remove("MASQUE_ECHO_SERVER_ADDR")
            .env("RUST_LOG", "masque_e2e=error")
            .env("MASQUE_BENCH_VERIFY_TLS", value)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{transport}");
        let logs = [output.stdout, output.stderr].concat();
        assert!(
            String::from_utf8_lossy(&logs).contains("MASQUE_BENCH_VERIFY_TLS must be 0 or 1"),
            "{transport} should identify the invalid setting"
        );
    }
}

#[test]
fn both_transports_reject_invalid_tls_flags() {
    for value in ["true", "", "2"] {
        assert_invalid_flag(OsStr::new(value));
    }
}

#[cfg(unix)]
#[test]
fn both_transports_reject_non_unicode_tls_flags() {
    use std::os::unix::ffi::OsStrExt;
    assert_invalid_flag(OsStr::from_bytes(&[0xff]));
}
