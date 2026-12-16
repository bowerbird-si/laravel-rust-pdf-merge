//! Application-scoped PDF merger factory service and Laravel HTTP response helpers.

use laravel::http::{HeaderValue, Response, StatusCode, header};
use laravel_rust_pdf_merge_core::{
    DispositionKind, Fpdi, Orientation, PageSize, PdfError, PdfMerger, Result, Unit, content_disposition,
};

use crate::config::{ConfigError, PdfMergeConfig};

/// Configured PDF merger and FPDI factory service bound into the Laravel container
/// (`PDFMerger` facade / `app('PDFMerger')` in PHP).
///
/// ```
/// use laravel_rust_pdf_merge::{PageSelection, PdfMergeConfig, PdfMergerService, PdfReader};
///
/// let service = PdfMergerService::new(PdfMergeConfig::default())?;
/// let mut doc = service.fpdi_default();
/// doc.add_page(None, None, 0)?;
/// let sample = doc.output()?;
///
/// let mut merger = service.init();
/// merger.set_file_name("combined.pdf");
/// merger.add_bytes(sample.clone(), PageSelection::All, None)?;
/// merger.add_bytes(sample, PageSelection::All, None)?;
/// merger.merge(None)?;
///
/// let response = service.download(&mut merger)?;
/// assert_eq!(response.status(), laravel::http::StatusCode::OK);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct PdfMergerService {
    config: PdfMergeConfig,
}

impl PdfMergerService {
    /// Creates a new [`PdfMergerService`] after validating `config`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any setting in `config` is invalid.
    pub fn new(config: PdfMergeConfig) -> std::result::Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Returns the validated [`PdfMergeConfig`].
    #[must_use]
    pub const fn config(&self) -> &PdfMergeConfig {
        &self.config
    }

    /// Creates a fresh [`PdfMerger`] initialized with this service's configured security limits
    /// and default filename (`PDFMerger::init()` in PHP).
    #[must_use]
    pub fn init(&self) -> PdfMerger {
        let mut merger = PdfMerger::new().with_limits(self.config.parser_limits());
        merger.set_file_name(self.config.default_filename.clone());
        merger
    }

    /// Creates a fresh [`Fpdi`] instance initialized with A4 portrait in millimeters and this
    /// service's configured security limits.
    #[must_use]
    pub fn fpdi_default(&self) -> Fpdi {
        Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4).with_limits(self.config.parser_limits())
    }

    /// Creates a fresh [`Fpdi`] instance with custom orientation, unit, and page size, applying
    /// this service's configured security limits.
    #[must_use]
    pub fn fpdi(&self, orientation: Orientation, unit: Unit, size: PageSize) -> Fpdi {
        Fpdi::new(orientation, unit, size).with_limits(self.config.parser_limits())
    }

    /// Builds an inline HTTP 200 PDF [`Response`] (`$merger->stream()` in PHP).
    ///
    /// Sets `Content-Type: application/pdf`, a sanitized RFC 6266 `Content-Disposition: inline; ...`
    /// header, and `Content-Length`.
    pub fn stream(&self, merger: &mut PdfMerger) -> Result<Response> {
        stream_response(merger)
    }

    /// Builds an attachment download HTTP 200 PDF [`Response`] (`$merger->download()` in PHP).
    ///
    /// Sets `Content-Type: application/pdf`, a sanitized RFC 6266 `Content-Disposition: attachment; ...`
    /// header, and `Content-Length`.
    pub fn download(&self, merger: &mut PdfMerger) -> Result<Response> {
        download_response(merger)
    }
}

/// Extension methods adding Laravel HTTP [`Response`] helpers directly to [`PdfMerger`].
pub trait PdfMergerResponseExt {
    /// Builds an inline HTTP 200 `application/pdf` [`Response`] (`PDFMerger::stream` in PHP).
    fn stream(&mut self) -> Result<Response>;

    /// Builds an attachment download HTTP 200 `application/pdf` [`Response`]
    /// (`PDFMerger::download` in PHP).
    fn download(&mut self) -> Result<Response>;
}

impl PdfMergerResponseExt for PdfMerger {
    fn stream(&mut self) -> Result<Response> {
        stream_response(self)
    }

    fn download(&mut self) -> Result<Response> {
        download_response(self)
    }
}

/// Builds an inline HTTP 200 PDF [`Response`] from `merger`.
pub fn stream_response(merger: &mut PdfMerger) -> Result<Response> {
    let filename = merger.file_name().to_owned();
    let disposition = content_disposition(DispositionKind::Inline, &filename)?;
    let bytes = merger.output()?;
    build_pdf_response(bytes, &disposition)
}

/// Builds an attachment download HTTP 200 PDF [`Response`] from `merger`.
pub fn download_response(merger: &mut PdfMerger) -> Result<Response> {
    let filename = merger.file_name().to_owned();
    let disposition = content_disposition(DispositionKind::Attachment, &filename)?;
    let bytes = merger.output()?;
    build_pdf_response(bytes, &disposition)
}

fn build_pdf_response(bytes: Vec<u8>, disposition: &str) -> Result<Response> {
    let disp_val = HeaderValue::from_str(disposition)
        .map_err(|e| PdfError::InvalidArgument(format!("invalid Content-Disposition header: {e}")))?;
    let len_val = HeaderValue::from_str(&bytes.len().to_string())
        .map_err(|e| PdfError::Writer(format!("invalid Content-Length header: {e}")))?;

    let mut response = Response::new(bytes).with_status(StatusCode::OK);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/pdf"));
    headers.insert(header::CONTENT_DISPOSITION, disp_val);
    headers.insert(header::CONTENT_LENGTH, len_val);
    Ok(response)
}
