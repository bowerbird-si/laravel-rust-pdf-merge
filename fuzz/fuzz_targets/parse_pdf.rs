#![no_main]

use laravel_rust_pdf_merge_core::{
    Fpdi, ImportOptions, Orientation, PageBoundary, PageSize, ParserLimits, PdfParser, PdfReader,
    Unit, UseTemplateOptions,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ParserLimits::new()
        .with_max_input_bytes(256 * 1024)
        .with_max_decompressed_stream_bytes(64 * 1024)
        .with_max_nested_object_level(16)
        .with_max_nested_objects_count(2048)
        .with_max_xref_entries(2048)
        .with_max_object_count(2048)
        .with_max_pages(64);

    if let Ok(parser) = PdfParser::from_bytes_with_limits(data.to_vec(), limits.clone()) {
        let _ = parser.pdf_version();
        let _ = parser.cross_reference();
        let reader = PdfReader::new(parser);
        if let Ok(count) = reader.page_count() {
            for p in 1..=count.min(4) {
                if let Ok(page) = reader.page(p) {
                    let _ = page.rotation();
                    let _ = page.boundary(PageBoundary::CropBox, true);
                    let _ = page.content_stream();
                    let _ = page.external_links(PageBoundary::CropBox);
                }
            }
        }
    }

    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4).with_limits(limits);
    if let Ok(count) = fpdi.set_source_bytes(data.to_vec()) {
        if count > 0 {
            if let Ok(tpl) = fpdi.import_page_with_options(
                1,
                ImportOptions::new().with_import_external_links(true),
            ) {
                if fpdi.add_page(None, None, 0).is_ok() {
                    let _ = fpdi.use_template(&tpl, UseTemplateOptions::new());
                    let _ = fpdi.output();
                }
            }
        }
    }
});
