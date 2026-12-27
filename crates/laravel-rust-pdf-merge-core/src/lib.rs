//! Framework-free Rust port of [`setasign/fpdi`](https://github.com/Setasign/FPDI) v2.6.12 and
//! [`webklex/laravel-pdfmerger`](https://github.com/Webklex/laravel-pdfmerger) 1.3.2 (with the
//! minimal [`setasign/fpdf`](https://github.com/Setasign/FPDF) 1.9.0 writer surface).
//! Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! ```
//! use laravel_rust_pdf_merge_core::{
//!     Fpdi, Orientation, PageSelection, PageSize, PdfMerger, PdfReader, Unit, UseTemplateOptions,
//! };
//!
//! // Build a minimal 1-page PDF using Fpdi, then merge two copies with PdfMerger.
//! let mut doc = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4);
//! doc.add_page(None, None, 0)?;
//! let single_pdf = doc.output()?;
//!
//! let mut merger = PdfMerger::new();
//! merger.add_bytes(single_pdf.clone(), PageSelection::All, None)?;
//! merger.add_bytes(single_pdf, PageSelection::All, None)?;
//! merger.merge(None)?;
//! let merged = merger.output()?;
//!
//! let reader = PdfReader::from_bytes(merged)?;
//! assert_eq!(reader.page_count()?, 2);
//! # Ok::<(), laravel_rust_pdf_merge_core::PdfError>(())
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod error;
pub mod filters;
pub mod fpdi;
pub mod limits;
pub mod merger;
pub mod parser;
pub mod reader;
mod tokenizer;
pub mod types;
pub mod xref;

pub use error::{PdfError, Result};
pub use filters::{
    decode_ascii_hex, decode_ascii85, decode_flate, decode_lzw, decode_predictor, decode_stream_filters,
    encode_ascii_hex,
};
pub use fpdi::{
    Fpdi, ImportOptions, Orientation, PageSize, TemplateId, TemplateSize, Unit, UseTemplateOptions,
};
pub use limits::{FREE_CHAIN_NODES, MAX_CHAIN_STEPS, MAX_LINK_VALUES, ParserLimits};
pub use merger::{
    DEFAULT_FILENAME, DispositionKind, PageSelection, PdfMerger, content_disposition, validate_filename,
};
pub use parser::{PdfParser, ReadCost};
pub use reader::{ExternalLink, GraphicsState, Matrix2D, Page, PageBoundary, PdfReader, Rectangle};
pub use types::{
    PdfArray, PdfDictionary, PdfIndirectObject, PdfIndirectRef, PdfStream, PdfValue, escape_pdf_name,
    escape_pdf_string, unescape_pdf_name, unescape_pdf_string,
};
pub use xref::{CrossReference, XrefEntry};
