#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    sw_kernel::fuzz::view_cut_reads_every_row_once(data);
});
