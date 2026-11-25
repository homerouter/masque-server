#![no_main]

use libfuzzer_sys::fuzz_target;
use masque::config;

// Use the startup parser directly without a temporary key file on every input.
#[expect(dead_code, reason = "only the in-memory ECH parser is used here")]
#[path = "../../src/server/tls/ech.rs"]
mod ech;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = config::parse_toml(text);
    }
    let _ = ech::KeyBundle::parse(data);
});
