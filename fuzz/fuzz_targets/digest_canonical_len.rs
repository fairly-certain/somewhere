#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    sw_digest::fuzz::canonical_len_is_the_length_of_the_canonical_form(data);
});
