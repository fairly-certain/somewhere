#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    sw_digest::fuzz::format_number_writes_the_shortest_form(data);
});
