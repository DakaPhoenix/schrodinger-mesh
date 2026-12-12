#![no_main]
use libfuzzer_sys::fuzz_target;
use pq_crypto::sha256_hex;
use radix_kernel::ct_eq_bytes;

fuzz_target!(|data: &[u8]| {
    let _ = sha256_hex(data);
    let _ = ct_eq_bytes(data, data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = serde_json::from_str::<serde_json::Value>(s);
    }
});
