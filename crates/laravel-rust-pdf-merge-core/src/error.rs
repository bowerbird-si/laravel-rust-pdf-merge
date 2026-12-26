//! Typed errors for PDF parsing, page import, writing, and merging.

use thiserror::Error;

/// Result alias returned by operations in `laravel-rust-pdf-merge-core`.
pub type Result<T> = std::result::Result<T, PdfError>;

/// Errors returned while parsing, importing, writing, or merging PDF documents.
///
/// Maps PHP exceptions from `setasign/fpdi` (`FpdiException`, `PdfParserException`,
/// `CrossReferenceException`, `FilterException`, `PdfTypeException`, `PdfReaderException`),
/// `setasign/fpdf` (`Exception`), and `webklex/laravel-pdfmerger` (`Exception`).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PdfError {
    /// I/O error while reading or writing a file.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Input PDF file header or syntax is invalid (`PdfParserException` in PHP).
    #[error("PDF parser error: {0}")]
    Parser(String),

    /// Cross-reference table or stream is invalid or missing (`CrossReferenceException` in PHP).
    #[error("cross-reference error: {0}")]
    CrossReference(String),

    /// Source PDF is encrypted and cannot be imported (`CrossReferenceException::ENCRYPTED` in PHP).
    #[error("PDF document is encrypted and cannot be processed")]
    Encrypted,

    /// Stream decompression or decoding failed (`FilterException` in PHP).
    #[error("stream filter error: {0}")]
    Filter(String),

    /// Stream uses a filter that is not supported (`FilterException::UNSUPPORTED_FILTER` in PHP).
    #[error("unsupported stream filter: {0}")]
    UnsupportedFilter(String),

    /// Unexpected PDF object type (`PdfTypeException` in PHP).
    #[error("unexpected PDF type: {0}")]
    Type(String),

    /// Page tree or page boundary error (`PdfReaderException` in PHP).
    #[error("PDF reader error: {0}")]
    Reader(String),

    /// Cyclic reference detected in `/Prev`, `/Pages`, `/Parent`, `/ObjStm`, or indirect objects.
    ///
    /// FPDI reports a `/Prev` cycle as `CrossReferenceException::CYCLIC_STRUCTURE`, a reference
    /// cycle as a `PdfParserException` and a page tree cycle as a `PdfReaderException`; this crate
    /// reports all three as this variant.
    #[error("cyclic PDF structure detected: {0}")]
    CycleDetected(String),

    /// Security or resource limit exceeded (decompressed size, nesting depth, object count, etc.).
    #[error("security limit exceeded: {0}")]
    LimitExceeded(String),

    /// Invalid argument passed by the caller (`InvalidArgumentException` / `BadMethodCallException` in PHP).
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Error while assembling or writing the output PDF (`FPDF::Error` in PHP).
    #[error("PDF writer error: {0}")]
    Writer(String),

    /// Error in high-level `PdfMerger` operations (`Webklex\PDFMerger\PDFMerger` in PHP).
    #[error("PDF merger error: {0}")]
    Merger(String),
}
