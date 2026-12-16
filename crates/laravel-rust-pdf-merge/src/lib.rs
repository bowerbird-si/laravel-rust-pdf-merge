//! Rust port of setasign/fpdi: and webklex/laravel-pdfmerger: parse existing PDFs, import pages as templates, and merge documents.
//!
//! Upstream: <https://github.com/Setasign/FPDI>
//!
//! ```
//! assert_eq!(laravel_rust_pdf_merge::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_pdf_merge::version().is_empty());
/// ```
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
