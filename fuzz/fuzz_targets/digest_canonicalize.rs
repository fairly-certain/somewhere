#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    sw_digest::fuzz::canonicalize_is_a_fixed_point(data);
});
