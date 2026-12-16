//! Rust port of [`setasign/fpdi`](https://github.com/Setasign/FPDI) v2.6.12 and
//! [`webklex/laravel-pdfmerger`](https://github.com/Webklex/laravel-pdfmerger) 1.3.2: parse
//! existing PDFs, import pages as Form XObject templates, overlay/stamp pages, and merge PDFs
//! in Laravel for Rust. Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! ```
//! use laravel_rust_pdf_merge::{
//!     Fpdi, Orientation, PageSelection, PageSize, PdfMerger, PdfReader, Unit,
//! };
//!
//! let mut doc = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
//! doc.add_page(None, None, 0)?;
//! let one_page = doc.output()?;
//!
//! let mut merger = PdfMerger::new();
//! merger.set_file_name("merged.pdf");
//! merger.add_bytes(one_page.clone(), PageSelection::All, None)?;
//! merger.add_bytes(one_page, PageSelection::All, None)?;
//! merger.merge(None)?;
//! let merged_bytes = merger.output()?;
//!
//! let reader = PdfReader::from_bytes(merged_bytes)?;
//! assert_eq!(reader.page_count()?, 2);
//! # Ok::<(), laravel_rust_pdf_merge::PdfError>(())
//! ```
//!
//! Register [`PdfMergeServiceProvider`] on your Laravel for Rust application to bind
//! [`PdfMergerService`] from [`PdfMergeConfig`]:
//!
//! ```
//! use laravel::Application;
//! use laravel_rust_pdf_merge::PdfMergeServiceProvider;
//!
//! let _app = Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(PdfMergeServiceProvider::new());
//!     })
//!     .create();
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod provider;
mod service;

pub use laravel_rust_pdf_merge_core::*;

pub use config::{ConfigError, PdfMergeConfig};
pub use provider::PdfMergeServiceProvider;
pub use service::{PdfMergerResponseExt, PdfMergerService, download_response, stream_response};

/// Returns the version of this crate.
///
/// ```
/// assert!(!laravel_rust_pdf_merge::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
