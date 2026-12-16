# Getting started

Install `laravel-rust-pdf-merge`, merge two PDFs in memory with `PdfMerger`, overlay a template with `Fpdi`, and wire `PdfMergeServiceProvider` into a Laravel for Rust application.

## Prerequisites

- Rust 1.99 or newer (edition 2024).
- No native C libraries or external binaries are required; zlib inflation and deflation use pure Rust (`flate2` with `rust_backend`).

## Installation

Add the adapter crate (for Laravel for Rust applications) or the framework-free core crate:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-pdf-merge laravel-rust-pdf-merge
```

To use the PDF parser, template importer, and merger without the Laravel framework dependency:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-pdf-merge laravel-rust-pdf-merge-core
```

## Minimal example

The example below mirrors [`crates/laravel-rust-pdf-merge/examples/quickstart.rs`](../crates/laravel-rust-pdf-merge/examples/quickstart.rs), which CI builds and runs.

```rust
use laravel_rust_pdf_merge::{
    Fpdi, Orientation, PageSelection, PageSize, PdfMerger, PdfReader, Unit, UseTemplateOptions,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut first = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
    first.add_page(None, None, 0)?;
    let first_bytes = first.output()?;

    let mut second = Fpdi::new(Orientation::Landscape, Unit::Mm, PageSize::A4);
    second.add_page(None, None, 0)?;
    let second_bytes = second.output()?;

    let mut merger = PdfMerger::new();
    merger.set_file_name("quarterly-pack.pdf");
    merger.add_bytes(first_bytes.clone(), PageSelection::All, None)?;
    merger.add_bytes(second_bytes, PageSelection::All, None)?;
    merger.merge(None)?;
    let merged = merger.output()?;

    let mut stamped = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
    stamped.set_source_bytes(first_bytes)?;
    let tpl = stamped.import_page(1)?;
    stamped.add_page(None, None, 0)?;
    stamped.use_template(&tpl, UseTemplateOptions::new().at(10.0, 10.0).with_width(190.0))?;
    let overlaid = stamped.output()?;

    assert_eq!(PdfReader::from_bytes(merged)?.page_count()?, 2);
    assert_eq!(PdfReader::from_bytes(overlaid)?.page_count()?, 1);
    Ok(())
}
```

## Registering in Laravel for Rust

Register `PdfMergeServiceProvider` when configuring your `Application`. The provider discovers `PdfMergeConfig` from environment variables and binds `PdfMergerService` as a singleton:

```rust
use laravel::Application;
use laravel_rust_pdf_merge::PdfMergeServiceProvider;

fn create_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(PdfMergeServiceProvider::new());
        })
        .create()
}
```

### Environment configuration

| Environment variable | Type | Default | Purpose |
| --- | --- | --- | --- |
| `PDF_MERGE_DEFAULT_FILENAME` | string | `undefined.pdf` | Default output filename for `save`, `stream`, and `download` |
| `PDF_MERGE_MAX_INPUT_BYTES` | integer | `67108864` (64 MiB) | Maximum input PDF size in bytes |
| `PDF_MERGE_MAX_DECOMPRESSED_BYTES` | integer | `33554432` (32 MiB) | Maximum decompressed bytes per stream |
| `PDF_MERGE_MAX_NESTED_LEVEL` | integer | `20` | Maximum nesting depth for direct arrays and dictionaries |
| `PDF_MERGE_MAX_XREF_DEPTH` | integer | `128` | Maximum `/Prev` cross-reference chain depth |
| `PDF_MERGE_MAX_OBJECT_COUNT` | integer | `500000` | Maximum indirect objects parsed or copied per document |
| `PDF_MERGE_MAX_PAGES` | integer | `100000` | Maximum pages accepted per source document |

## Next steps

- Follow end-to-end recipes in the [Cookbook](cookbook.md).
- Compare PHP and Rust calls in [Migrating from PHP](migrating-from-php.md).
- Review untrusted-input bounds in [Security](security.md).
