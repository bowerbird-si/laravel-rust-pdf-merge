# Migrating from PHP

Side-by-side PHP-to-Rust mapping for `setasign/fpdi` v2.6.12 and `webklex/laravel-pdfmerger` 1.3.2, plus every deliberate difference documented in `parity.toml`.

## Before and after

### Merging files with `PDFMerger`

In PHP (`webklex/laravel-pdfmerger`):

```php
use Webklex\PDFMerger\Facades\PDFMergerFacade as PDFMerger;

$merger = PDFMerger::init();
$merger->addPDF('/path/to/first.pdf', 'all');
$merger->addPDF('/path/to/second.pdf', [1, 3], 'L');
$merger->setFileName('combined.pdf');
$merger->merge();
return $merger->download();
```

In Rust (`laravel-rust-pdf-merge`):

```rust
use laravel::http::Response;
use laravel_rust_pdf_merge::{Orientation, PageSelection, PdfError, PdfMergerService};

fn merge_pdfs(service: &PdfMergerService) -> Result<Response, PdfError> {
    let mut merger = service.init();
    merger.add_pdf("/path/to/first.pdf", PageSelection::All, None)?;
    merger.add_pdf(
        "/path/to/second.pdf",
        PageSelection::Pages(vec![1, 3]),
        Some(Orientation::Landscape),
    )?;
    merger.set_file_name("combined.pdf");
    merger.merge(None)?;
    service.download(&mut merger)
}
```

### Importing and scaling pages with `Fpdi`

In PHP (`setasign/fpdi`):

```php
use setasign\Fpdi\Fpdi;

$fpdi = new Fpdi('P', 'mm', 'A4');
$pageCount = $fpdi->setSourceFile('/path/to/input.pdf');
$tpl = $fpdi->importPage(1, '/CropBox', true, true);
$size = $fpdi->getTemplateSize($tpl, 105);
$fpdi->AddPage('P', 'A4');
$fpdi->useTemplate($tpl, 10, 15, 105);
$bytes = $fpdi->Output('S');
```

In Rust (`laravel-rust-pdf-merge`):

```rust
use laravel_rust_pdf_merge::{
    Fpdi, ImportOptions, Orientation, PageBoundary, PageSize, PdfError, Unit, UseTemplateOptions,
};

fn import_scaled(path: &str) -> Result<Vec<u8>, PdfError> {
    let mut fpdi = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
    let _page_count = fpdi.set_source_file(path)?;
    let tpl = fpdi.import_page_with_options(
        1,
        ImportOptions::new()
            .with_box(PageBoundary::CropBox)
            .with_group_xobject(true)
            .with_import_external_links(true),
    )?;
    let _size = fpdi.get_template_size(&tpl, Some(105.0), None)?;
    fpdi.add_page(Some(Orientation::Portrait), Some(PageSize::A4), 0)?;
    fpdi.use_template(&tpl, UseTemplateOptions::new().at(10.0, 15.0).with_width(105.0))?;
    fpdi.output()
}
```

## API mapping

| PHP call | Rust equivalent | Notes |
| --- | --- | --- |
| `new Fpdi($orientation, $unit, $size)` | `Fpdi::new(Orientation, Unit, PageSize)` | Defaults via `Fpdi::default()` (`P`, `mm`, `A4`) |
| `$fpdi->setSourceFile($path)` | `fpdi.set_source_file(path)` | Use `set_source_bytes(bytes)` for in-memory buffers |
| `$fpdi->importPage($n, $box, $group, $links)` | `fpdi.import_page(n)` / `import_page_with_options(n, opts)` | Page numbers remain 1-based |
| `$fpdi->getTemplateSize($tpl, $w, $h)` | `fpdi.get_template_size(&tpl, w, h)` | Returns `TemplateSize { width, height, orientation }` |
| `$fpdi->useTemplate($tpl, $x, $y, $w, $h, $adj)` | `fpdi.use_template(&tpl, UseTemplateOptions)` | Builder methods `.at(x, y)`, `.with_width(w)`, `.with_adjust_page_size(true)` |
| `$fpdi->beginTemplate($w, $h, $group)` / `endTemplate()` | `fpdi.begin_template(w, h, group)` / `end_template()` | Reusable Form XObject templates |
| `$fpdi->Output('S')` / `Output('F', $path)` | `fpdi.output()` / `fpdi.output_to_file(path)` | Returns `Result<Vec<u8>>` |
| `PDFMerger::init()` | `service.init()` or `merger.init()` | Creates or resets a `PdfMerger` |
| `$merger->addPDF($path, $pages, $orient)` | `merger.add_pdf(path, PageSelection, orient)` | Supports `PageSelection::All`, `Pages(vec![...])`, or `PageSelection::parse("1,3-5")` |
| `$merger->addString($bytes, $pages, $orient)` | `merger.add_bytes(bytes, PageSelection, orient)` | Kept in memory; no temporary files written to disk |
| `$merger->merge($orient)` | `merger.merge(orient)` | Merges queued PDFs |
| `$merger->duplexMerge($orient)` | `merger.duplex_merge(orient)` | Adds blank page when running page count is odd |
| `$merger->save($path)` / `output()` | `merger.save(path)` / `merger.output()` | Writes to disk or returns `Vec<u8>` |
| `$merger->stream()` / `download()` | `service.stream(&mut merger)` / `service.download(&mut merger)` | Also available via `PdfMergerResponseExt` trait |

## Deliberate differences from PHP

Every `diverged` row in [`parity.toml`](../parity.toml) is listed below:

1. **PDF 1.5+ cross-reference streams (`xref.compressed_stream`):** Free `setasign/fpdi` v2.6.12 throws `CrossReferenceException::COMPRESSED_XREF` on `/Type /XRef` streams (requiring a commercial add-on). This crate parses PDF 1.5+ cross-reference streams, `/W` field widths, `/Index` subsections, and hybrid `/XRefStm` trailers natively.
2. **PDF 1.5+ object streams (`xref.object_streams`):** Free `setasign/fpdi` v2.6.12 rejects compressed objects stored in `/Type /ObjStm` streams. This crate decodes `/Type /ObjStm` object streams natively with object-count and decompression bounds.
3. **Stream predictors (`filter.predictor`):** Free `setasign/fpdi` v2.6.12 throws `IMPLEMENTED_IN_FPDI_PDF_PARSER` when `/DecodeParms /Predictor > 1`. This crate implements TIFF Predictor 2 and PNG Predictors 10–15 natively.
4. **PHP writer adapters (`fpdi.php_writer_backends`):** PHP's `Tcpdf\Fpdi` and `Tfpdf\Fpdi` classes adapt PHP PDF libraries and do not apply in Rust. This crate ships its own native minimal PDF writer matching `setasign/fpdf` 1.9.0 output.
5. **Duplex merge blank-page insertion (`merger.duplex_merge`):** `webklex/laravel-pdfmerger` 1.3.2 accesses the protected property `FPDF::$page` inside `doMerge()`, which throws a PHP `Error` on FPDF 1.8+/1.9. This crate implements the documented duplex blank-page behaviour using `page_no() % 2`.
6. **Memory-only `add_bytes` and sanitized HTTP headers:** `add_bytes` keeps PDFs in memory rather than creating temporary files under `storage_path('tmp/...')`, and `stream`/`download` reject CR/LF control characters and path separators in filenames.
7. **`/DecodeParms` of a content stream that is kept as it is:** a page with one content stream keeps that stream, compressed as it is. FPDI copies its `/Filter` and leaves `/DecodeParms` out, so that a stream with a predictor in it no longer decodes in the document FPDI writes. This crate copies both.

What is the same in PHP, and what is not, is in the [README](../README.md#differences-from-php): encrypted and signed documents, the limits of this port, and the bytes of the document written.

## Link bytes

`ExternalLink::uri` holds the original bytes in a `Vec<u8>`. For display, strip a leading `FE FF` byte order mark and decode the remaining pairs as UTF-16BE with `String::from_utf16`. Otherwise try `std::str::from_utf8`. Keep the original bytes if decoding fails. The writer copies them unchanged, even for a URI outside UTF-8.
