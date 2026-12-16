# Cookbook

Task-oriented recipes for merging uploaded PDFs, selecting page ranges, overlaying letterhead stamps, padding documents for duplex printing, and returning Laravel HTTP responses.

## Merge selected pages and return a download response

**Goal:** Combine specific pages from two PDFs inside a Laravel handler and return an attachment HTTP response with a safe `Content-Disposition` header.

**Setup:** Register `PdfMergeServiceProvider` and resolve `PdfMergerService` from the container.

```rust
use laravel::http::Response;
use laravel_rust_pdf_merge::{PageSelection, PdfError, PdfMergerService};

fn build_pack(
    service: &PdfMergerService,
    cover_pdf: Vec<u8>,
    appendix_pdf: Vec<u8>,
) -> Result<Response, PdfError> {
    let mut merger = service.init();
    merger.set_file_name("client-pack-2026.pdf");
    merger.add_bytes(cover_pdf, PageSelection::parse("1")?, None)?;
    merger.add_bytes(appendix_pdf, PageSelection::parse("2, 4-6")?, None)?;
    merger.merge(None)?;
    service.download(&mut merger)
}
```

**How it works and pitfalls:**

- `service.init()` creates a fresh `PdfMerger` with your configured `ParserLimits` and `PDF_MERGE_DEFAULT_FILENAME`, avoiding shared state between requests.
- `PageSelection::parse` expects 1-based page numbers and inclusive ranges (`start <= end`); passing `0` or an out-of-range page returns `PdfError::Merger` or `PdfError::InvalidArgument`.
- `service.download(&mut merger)` sets `Content-Type: application/pdf`, an RFC 6266 / RFC 8187 `Content-Disposition: attachment; ...` header, and `Content-Length`. Filenames with CR/LF or path separators are rejected with `PdfError::InvalidArgument`.

## Overlay a letterhead or watermark stamp onto every page

**Goal:** Place an existing letterhead or watermark PDF on top of every page of a source PDF using Form XObjects.

**Setup:** Works with either `laravel-rust-pdf-merge` or the framework-free `laravel-rust-pdf-merge-core`.

```rust
use laravel_rust_pdf_merge::{
    Fpdi, ImportOptions, Orientation, PageBoundary, PageSize, PdfError, Unit, UseTemplateOptions,
};

fn stamp_all_pages(source_pdf: Vec<u8>, stamp_pdf: Vec<u8>) -> Result<Vec<u8>, PdfError> {
    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);

    fpdi.set_source_bytes(stamp_pdf)?;
    let stamp_tpl = fpdi.import_page_with_options(
        1,
        ImportOptions::new()
            .with_box(PageBoundary::CropBox)
            .with_group_xobject(true),
    )?;

    let page_count = fpdi.set_source_bytes(source_pdf)?;
    for page_num in 1..=page_count {
        let base_tpl = fpdi.import_page(page_num)?;
        fpdi.add_page(None, None, 0)?;
        let size = fpdi.use_template(&base_tpl, UseTemplateOptions::new().with_adjust_page_size(true))?;
        fpdi.use_template(
            &stamp_tpl,
            UseTemplateOptions::new().with_width(size.width),
        )?;
    }

    fpdi.output()
}
```

**How it works and pitfalls:**

- Importing `stamp_tpl` once outside the loop embeds the stamp as a single Form XObject reused across every output page instead of duplicating its resources.
- `with_group_xobject(true)` preserves PDF 1.4 transparency groups on the overlay.
- `with_adjust_page_size(true)` resizes each output page to match the imported source page's rotated `CropBox`.

## Pad documents for double-sided (duplex) printing

**Goal:** Merge multiple multi-page documents so each document starts on an odd-numbered front sheet when printed duplex.

```rust
use laravel_rust_pdf_merge::{Orientation, PageSelection, PdfError, PdfMerger};

fn build_duplex_batch(documents: Vec<Vec<u8>>) -> Result<Vec<u8>, PdfError> {
    let mut merger = PdfMerger::new();
    for doc in documents {
        merger.add_bytes(doc, PageSelection::All, None)?;
    }
    merger.duplex_merge(Some(Orientation::Portrait))?;
    merger.output()
}
```

**How it works and pitfalls:**

- After importing each document, `duplex_merge` checks `page_no() % 2 == 1` and inserts a blank page matching the last imported page's dimensions so the next document begins on an odd page.
- Calling `duplex_merge(None)` defaults to `Orientation::Portrait`, matching the PHP signature `duplexMerge($orientation = 'P')`.

## Import a trimmed page box and preserve external links

**Goal:** Import a page cropped to its `TrimBox` while keeping clickable external `https://` URI annotations aligned across rotation and scaling.

```rust
use laravel_rust_pdf_merge::{
    Fpdi, ImportOptions, Orientation, PageBoundary, PageSize, PdfError, Unit, UseTemplateOptions,
};

fn import_trimmed_with_links(source_pdf: Vec<u8>) -> Result<Vec<u8>, PdfError> {
    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Pt, PageSize::A4);
    fpdi.set_source_bytes(source_pdf)?;

    let tpl = fpdi.import_page_with_options(
        1,
        ImportOptions::new()
            .with_box(PageBoundary::TrimBox)
            .with_import_external_links(true),
    )?;
    fpdi.add_page(None, None, 0)?;
    fpdi.use_template(
        &tpl,
        UseTemplateOptions::new().with_adjust_page_size(true),
    )?;
    fpdi.output()
}
```

**How it works and pitfalls:**

- If the source page has no explicit `TrimBox`, `Page::boundary` falls back to `CropBox` and then `MediaBox`.
- Only external URI link annotations (`/Subtype /Link` with `/A << /S /URI ... >>` and no `/Dest`) are imported, matching `setasign/fpdi` v2.6.12.
