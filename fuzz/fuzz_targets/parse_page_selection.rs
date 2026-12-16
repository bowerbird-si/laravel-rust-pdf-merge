#![no_main]

use laravel_rust_pdf_merge_core::{
    DispositionKind, PageSelection, content_disposition, validate_filename,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = PageSelection::parse(s);
        let _ = validate_filename(s);
        let _ = content_disposition(DispositionKind::Attachment, s);
        let _ = content_disposition(DispositionKind::Inline, s);
    }
});
