#![no_main]

use laravel_rust_pdf_merge_core::{
    decode_ascii85, decode_ascii_hex, decode_flate, decode_lzw, decode_predictor,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let cap = 64 * 1024;
    let _ = decode_flate(data, cap);
    let _ = decode_lzw(data, true, cap);
    let _ = decode_lzw(data, false, cap);
    let _ = decode_ascii85(data, cap);
    let _ = decode_ascii_hex(data, cap);
    if let Some((&selector, rest)) = data.split_first() {
        let predictor = match selector % 6 {
            0 => 2,
            1 => 10,
            2 => 11,
            3 => 12,
            4 => 13,
            _ => 15,
        };
        let _ = decode_predictor(rest, predictor, 1, 8, 8, cap);
    }
});
