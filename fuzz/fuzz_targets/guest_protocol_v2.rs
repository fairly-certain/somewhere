#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    sw_guest_protocol::fuzz::v2_frames_decode_to_fixed_points(data);
});
