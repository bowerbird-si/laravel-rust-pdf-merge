//! High-level PDF merger matching `webklex/laravel-pdfmerger` 1.3.2.
//!
//! Ported from `webklex/laravel-pdfmerger` 1.3.2 (MIT License), `src/PDFMerger/PDFMerger.php`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{PdfError, Result};
use crate::fpdi::{Fpdi, Orientation, PageSize, Unit, UseTemplateOptions};
use crate::limits::ParserLimits;

/// Default filename used by [`PdfMerger`] (`PDFMerger::$fileName = 'undefined.pdf'` in PHP).
pub const DEFAULT_FILENAME: &str = "undefined.pdf";

/// Pages one parsed page selection may name, ranges counted one page at a time. FPDI has no such
/// limit; it keeps a selection from turning a short string into a list of any size.
pub const MAX_SELECTED_PAGES: usize = 100_000;

/// HTTP `Content-Disposition` kind for streaming or downloading a merged PDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DispositionKind {
    /// Inline display in the browser (`PDFMerger::stream`).
    Inline,
    /// Attachment download (`PDFMerger::download`).
    Attachment,
}

/// Page selection for a PDF queued in [`PdfMerger`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum PageSelection {
    /// Import all pages in order (`'all'` in PHP).
    #[default]
    All,
    /// Import an explicit ordered list of 1-based page numbers (`[1, 3, 2]` in PHP).
    Pages(Vec<usize>),
}

impl PageSelection {
    /// Parses a page selection string: `"all"` (case-insensitive) or comma-separated page numbers
    /// and inclusive ranges such as `"1, 3, 5-7"`.
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::All);
        }
        if trimmed.is_empty() {
            return Err(PdfError::Merger("page selection cannot be empty".to_owned()));
        }

        let mut pages: Vec<usize> = Vec::new();
        let mut selected = 0usize;
        let mut charge = |more: usize| -> Result<()> {
            selected = selected.saturating_add(more);
            if selected > MAX_SELECTED_PAGES {
                return Err(PdfError::LimitExceeded(format!(
                    "page selection \"{spec}\" names more than {MAX_SELECTED_PAGES} pages"
                )));
            }
            Ok(())
        };
        for part in trimmed.split(',') {
            let token = part.trim();
            if token.is_empty() {
                return Err(PdfError::Merger(format!(
                    "invalid empty segment in page range \"{spec}\""
                )));
            }
            if let Some((start_s, end_s)) = token.split_once('-') {
                let start: usize = start_s
                    .trim()
                    .parse()
                    .map_err(|_| PdfError::Merger(format!("invalid page range start in \"{token}\"")))?;
                let end: usize = end_s
                    .trim()
                    .parse()
                    .map_err(|_| PdfError::Merger(format!("invalid page range end in \"{token}\"")))?;
                if start == 0 || end == 0 || start > end {
                    return Err(PdfError::Merger(format!(
                        "invalid page range \"{token}\" (pages are 1-based and start <= end)"
                    )));
                }
                charge(end - start + 1)?;
                pages.extend(start..=end);
            } else {
                let p: usize = token
                    .parse()
                    .map_err(|_| PdfError::Merger(format!("invalid page number \"{token}\"")))?;
                if p == 0 {
                    return Err(PdfError::Merger("page numbers must be 1-based (>= 1)".to_owned()));
                }
                charge(1)?;
                pages.push(p);
            }
        }
        Ok(Self::Pages(pages))
    }
}

#[derive(Debug, Clone)]
enum MergeSource {
    File(PathBuf),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone)]
struct QueuedDocument {
    source: MergeSource,
    label: String,
    pages: PageSelection,
    orientation: Option<Orientation>,
}

/// Merges multiple PDF files or in-memory PDF byte slices into a single PDF document
/// (`Webklex\PDFMerger\PDFMerger` in PHP).
#[derive(Debug)]
pub struct PdfMerger {
    limits: ParserLimits,
    fpdi: Fpdi,
    files: Vec<QueuedDocument>,
    file_name: String,
    merged: bool,
}

impl Default for PdfMerger {
    fn default() -> Self {
        Self::new()
    }
}

impl PdfMerger {
    /// Creates a new `PdfMerger` with default security limits and filename `"undefined.pdf"`.
    #[must_use]
    pub fn new() -> Self {
        let limits = ParserLimits::default();
        Self {
            fpdi: Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4).with_limits(limits.clone()),
            limits,
            files: Vec::new(),
            file_name: DEFAULT_FILENAME.to_owned(),
            merged: false,
        }
    }

    /// Configures security limits for every PDF parsed by this merger.
    #[must_use]
    pub fn with_limits(mut self, limits: ParserLimits) -> Self {
        self.limits = limits.clone();
        self.fpdi = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4).with_limits(limits);
        self
    }

    /// Resets the internal FPDI document and clears all queued PDFs (`PDFMerger::init` in PHP).
    pub fn init(&mut self) -> &mut Self {
        self.fpdi = Fpdi::new(Orientation::Portrait, Unit::Mm, PageSize::A4).with_limits(self.limits.clone());
        self.files.clear();
        self.merged = false;
        self
    }

    /// Sets the target output filename (`PDFMerger::setFileName` in PHP).
    pub fn set_file_name(&mut self, file_name: impl Into<String>) -> &mut Self {
        self.file_name = file_name.into();
        self
    }

    /// Returns the configured output filename.
    #[must_use]
    pub fn file_name(&self) -> &str {
        &self.file_name
    }

    /// Queues a PDF file on disk for merging (`PDFMerger::addPDF` in PHP).
    ///
    /// Verifies that the path exists immediately, matching PHP's `addPDF`.
    pub fn add_pdf(
        &mut self,
        file_path: impl AsRef<Path>,
        pages: PageSelection,
        orientation: Option<Orientation>,
    ) -> Result<&mut Self> {
        let path = file_path.as_ref();
        if !path.is_file() {
            return Err(PdfError::Merger(format!(
                "could not locate PDF on '{}'",
                path.display()
            )));
        }
        validate_page_selection(&pages, &path.display().to_string())?;
        self.files.push(QueuedDocument {
            source: MergeSource::File(path.to_path_buf()),
            label: path.display().to_string(),
            pages,
            orientation,
        });
        Ok(self)
    }

    /// Queues an in-memory PDF byte buffer for merging (`PDFMerger::addString` in PHP).
    ///
    /// Keeps bytes in memory without creating temporary files on disk.
    pub fn add_bytes(
        &mut self,
        bytes: impl Into<Vec<u8>>,
        pages: PageSelection,
        orientation: Option<Orientation>,
    ) -> Result<&mut Self> {
        let data = bytes.into();
        validate_page_selection(&pages, "<bytes>")?;
        self.files.push(QueuedDocument {
            source: MergeSource::Bytes(data),
            label: "<bytes>".to_owned(),
            pages,
            orientation,
        });
        Ok(self)
    }

    /// Merges all queued PDFs into the internal document (`PDFMerger::merge` in PHP).
    pub fn merge(&mut self, orientation: Option<Orientation>) -> Result<&mut Self> {
        self.do_merge(orientation, false)?;
        Ok(self)
    }

    /// Merges all queued PDFs and appends a blank page after any document whose merge leaves
    /// the running page count odd (`PDFMerger::duplexMerge` in PHP).
    ///
    /// Defaults to [`Orientation::Portrait`] when `orientation` is `None`.
    pub fn duplex_merge(&mut self, orientation: Option<Orientation>) -> Result<&mut Self> {
        let default_orient = orientation.unwrap_or(Orientation::Portrait);
        self.do_merge(Some(default_orient), true)?;
        Ok(self)
    }

    /// Returns the merged PDF bytes (`PDFMerger::output` in PHP).
    pub fn output(&mut self) -> Result<Vec<u8>> {
        self.fpdi.output()
    }

    /// Saves the merged PDF to `file_path`, or to [`Self::file_name`] when `None`
    /// (`PDFMerger::save` in PHP).
    pub fn save(&mut self, file_path: Option<&Path>) -> Result<()> {
        let bytes = self.output()?;
        let target = match file_path {
            Some(p) => p.to_path_buf(),
            None => PathBuf::from(&self.file_name),
        };
        fs::write(target, bytes)?;
        Ok(())
    }

    fn do_merge(&mut self, global_orientation: Option<Orientation>, duplex_safe: bool) -> Result<()> {
        if self.files.is_empty() {
            return Err(PdfError::Merger("no PDFs to merge".to_owned()));
        }

        let queued = self.files.clone();
        for doc in queued {
            let effective_orientation = doc.orientation.or(global_orientation);
            let page_count = match doc.source {
                MergeSource::File(ref path) => {
                    let bytes = fs::read(path)?;
                    self.fpdi.set_source_bytes(bytes)?
                }
                MergeSource::Bytes(bytes) => self.fpdi.set_source_bytes(bytes)?,
            };

            let mut last_size = None;
            // PHP merges `for ($i = 1; $i <= $count; $i++)`: a declared count beyond the pages
            // that exist ends the merge at the first page that is missing.
            let mut page_numbers: Box<dyn Iterator<Item = usize>> = match &doc.pages {
                PageSelection::All => Box::new(1..=page_count),
                PageSelection::Pages(list) => Box::new(list.iter().copied()),
            };

            for page_num in page_numbers.by_ref() {
                if page_num < 1 || page_num > page_count {
                    return Err(PdfError::InvalidArgument(format!(
                        "page number \"{page_num}\" out of available page range (1 - {page_count}) in '{}'",
                        doc.label
                    )));
                }
                let tpl = self.fpdi.import_page(page_num)?;
                let size = self.fpdi.get_template_size(&tpl, None, None)?;
                let auto_orient = effective_orientation.unwrap_or(size.orientation);
                self.fpdi.add_page(
                    Some(auto_orient),
                    Some(PageSize::Custom(size.width, size.height)),
                    0,
                )?;
                self.fpdi.use_template(&tpl, UseTemplateOptions::new())?;
                last_size = Some(size);
            }

            if duplex_safe
                && self.fpdi.page_no() % 2 == 1
                && let Some(size) = last_size
            {
                let blank_orient = effective_orientation.unwrap_or(size.orientation);
                self.fpdi.add_page(
                    Some(blank_orient),
                    Some(PageSize::Custom(size.width, size.height)),
                    0,
                )?;
            }
        }

        self.merged = true;
        Ok(())
    }
}

fn validate_page_selection(pages: &PageSelection, label: &str) -> Result<()> {
    if let PageSelection::Pages(list) = pages {
        if list.is_empty() {
            return Err(PdfError::Merger(format!("'{label}' pages list cannot be empty")));
        }
        if list.contains(&0) {
            return Err(PdfError::Merger(format!(
                "'{label}' contains invalid page number 0 (pages are 1-based)"
            )));
        }
    }
    Ok(())
}

/// Validates a filename for safe use in HTTP `Content-Disposition` headers.
///
/// Rejects empty names, ASCII control characters (including CR/LF header injection),
/// and path separators (`/` and `\`).
pub fn validate_filename(name: &str) -> Result<&str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(PdfError::InvalidArgument("filename cannot be empty".to_owned()));
    }
    if trimmed
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b == b'/' || b == b'\\')
    {
        return Err(PdfError::InvalidArgument(
            "filename contains control characters or path separators".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Builds an RFC 6266 / RFC 8187 `Content-Disposition` header value for a PDF response.
pub fn content_disposition(kind: DispositionKind, filename: &str) -> Result<String> {
    let clean = validate_filename(filename)?;
    let prefix = match kind {
        DispositionKind::Inline => "inline",
        DispositionKind::Attachment => "attachment",
    };

    let ascii_fallback: String = clean
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();

    if clean.is_ascii() && !clean.contains('"') && !clean.contains(';') {
        Ok(format!("{prefix}; filename=\"{clean}\""))
    } else {
        let mut encoded = String::new();
        for b in clean.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                encoded.push(*b as char);
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        Ok(format!(
            "{prefix}; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"
        ))
    }
}
