#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    sw_transport::fuzz::frame_reads_back_as_one_event(data);
});
