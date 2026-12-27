//! FPDI page template importer, custom Form XObject templates, and minimal FPDF 1.9.0 writer.
//!
//! Ported from `setasign/fpdi` v2.6.12 (`FpdiTrait`, `FpdfTplTrait`, `FpdfTrait`) and the minimal
//! PDF writer surface of `setasign/fpdf` 1.9.0 (MIT License).

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::rc::Rc;
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::ZlibEncoder;

use crate::error::{PdfError, Result};
use crate::limits::ParserLimits;
use crate::parser::PdfParser;
use crate::reader::{ExternalLink, PageBoundary, PdfReader};
use crate::types::{PdfDictionary, PdfIndirectRef, PdfStream, PdfValue};

/// Measurement unit used for page sizes and coordinates (`FPDF::__construct($orientation, $unit, $size)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unit {
    /// PostScript points (`"pt"`, 1 pt = 1/72 in).
    Pt,
    /// Millimeters (`"mm"`, default in FPDF).
    Mm,
    /// Centimeters (`"cm"`).
    Cm,
    /// Inches (`"in"`).
    In,
}

impl Unit {
    /// Parses an FPDF unit string (`"pt"`, `"mm"`, `"cm"`, `"in"`).
    pub fn from_str_name(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "pt" => Ok(Self::Pt),
            "mm" => Ok(Self::Mm),
            "cm" => Ok(Self::Cm),
            "in" => Ok(Self::In),
            _ => Err(PdfError::InvalidArgument(format!("incorrect unit: {s}"))),
        }
    }

    /// Points per user unit (`$this->k` in FPDF).
    #[must_use]
    pub const fn points_per_unit(self) -> f64 {
        match self {
            Self::Pt => 1.0,
            Self::Mm => 72.0 / 25.4,
            Self::Cm => 72.0 / 2.54,
            Self::In => 72.0,
        }
    }
}

/// Page orientation (`"P"` / `"L"` in FPDF and `webklex/laravel-pdfmerger`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Orientation {
    /// Portrait (`"P"` / `"portrait"`).
    Portrait,
    /// Landscape (`"L"` / `"landscape"`).
    Landscape,
}

impl Orientation {
    /// Parses an orientation string (`"P"`, `"L"`, `"portrait"`, `"landscape"`).
    pub fn from_str_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "p" | "portrait" => Ok(Self::Portrait),
            "l" | "landscape" => Ok(Self::Landscape),
            _ => Err(PdfError::InvalidArgument(format!("incorrect orientation: {s}"))),
        }
    }

    /// Returns `"P"` or `"L"`.
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::Portrait => "P",
            Self::Landscape => "L",
        }
    }
}

/// Standard and custom FPDF page sizes (`$this->StdPageSizes` in FPDF).
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum PageSize {
    /// ISO A3 (841.89 × 1190.55 pt).
    A3,
    /// ISO A4 (595.28 × 841.89 pt, default in FPDF).
    A4,
    /// ISO A5 (420.94 × 595.28 pt).
    A5,
    /// US Letter (612 × 792 pt).
    Letter,
    /// US Legal (612 × 1008 pt).
    Legal,
    /// Custom `(width, height)` in the document's active [`Unit`].
    Custom(f64, f64),
}

impl PageSize {
    /// Parses a named FPDF page size (`"A3"`, `"A4"`, `"A5"`, `"Letter"`, `"Legal"`).
    pub fn from_str_name(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "a3" => Ok(Self::A3),
            "a4" => Ok(Self::A4),
            "a5" => Ok(Self::A5),
            "letter" => Ok(Self::Letter),
            "legal" => Ok(Self::Legal),
            _ => Err(PdfError::InvalidArgument(format!("unknown page size: {s}"))),
        }
    }

    /// Resolves to canonical `(short_side, long_side)` in user units (`FPDF::_getpagesize`).
    pub(crate) fn resolve_in_units(self, k: f64) -> Result<(f64, f64)> {
        let (a, b) = match self {
            Self::A3 => (841.89 / k, 1190.55 / k),
            Self::A4 => (595.28 / k, 841.89 / k),
            Self::A5 => (420.94 / k, 595.28 / k),
            Self::Letter => (612.0 / k, 792.0 / k),
            Self::Legal => (612.0 / k, 1008.0 / k),
            Self::Custom(w, h) => {
                if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
                    return Err(PdfError::InvalidArgument(
                        "custom page dimensions must be positive finite numbers".to_owned(),
                    ));
                }
                if w > h { (h, w) } else { (w, h) }
            }
        };
        Ok((a, b))
    }
}

/// Identifier of an imported PDF page or custom Form XObject template.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TemplateId(String);

impl TemplateId {
    /// Returns the internal template identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Dimensions and inferred orientation of an imported page or template (`Fpdi::getTemplateSize`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TemplateSize {
    /// Width in the document's active [`Unit`].
    pub width: f64,
    /// Height in the document's active [`Unit`].
    pub height: f64,
    /// `Landscape` if `width > height`, else `Portrait`.
    pub orientation: Orientation,
}

/// Options for [`Fpdi::import_page_with_options`] (`Fpdi::importPage` parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImportOptions {
    /// Page boundary box to clip/import (default: [`PageBoundary::CropBox`]).
    pub page_box: PageBoundary,
    /// Emit `/Group << /Type /Group /S /Transparency >>` and bump PDF version to 1.4 (default: `true`).
    pub group_xobject: bool,
    /// Extract and preserve external URI link annotations (default: `false`).
    pub import_external_links: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            page_box: PageBoundary::CropBox,
            group_xobject: true,
            import_external_links: false,
        }
    }
}

impl ImportOptions {
    /// Creates default import options (`CropBox`, `group_xobject = true`, `import_external_links = false`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the page boundary box to import.
    #[must_use]
    pub const fn with_box(mut self, page_box: PageBoundary) -> Self {
        self.page_box = page_box;
        self
    }

    /// Sets whether to define the Form XObject as a transparency group XObject.
    #[must_use]
    pub const fn with_group_xobject(mut self, enabled: bool) -> Self {
        self.group_xobject = enabled;
        self
    }

    /// Sets whether to import external URI link annotations.
    #[must_use]
    pub const fn with_import_external_links(mut self, enabled: bool) -> Self {
        self.import_external_links = enabled;
        self
    }
}

/// Options for placing a template onto a page (`Fpdi::useTemplate` parameters).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
#[non_exhaustive]
pub struct UseTemplateOptions {
    /// Upper-left X coordinate in user units (default: `0.0`).
    pub x: f64,
    /// Upper-left Y coordinate in user units (default: `0.0`).
    pub y: f64,
    /// Target width in user units; if `None` and `height` is `Some`, computed preserving aspect ratio.
    pub width: Option<f64>,
    /// Target height in user units; if `None` and `width` is `Some`, computed preserving aspect ratio.
    pub height: Option<f64>,
    /// Resize the current page to match the template's resulting dimensions (default: `false`).
    pub adjust_page_size: bool,
}

impl UseTemplateOptions {
    /// Creates default placement options at `(0, 0)` with original size and `adjust_page_size = false`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets placement position `(x, y)` in user units.
    #[must_use]
    pub const fn at(mut self, x: f64, y: f64) -> Self {
        self.x = x;
        self.y = y;
        self
    }

    /// Sets the target width in user units.
    #[must_use]
    pub const fn with_width(mut self, width: f64) -> Self {
        self.width = Some(width);
        self
    }

    /// Sets the target height in user units.
    #[must_use]
    pub const fn with_height(mut self, height: f64) -> Self {
        self.height = Some(height);
        self
    }

    /// Sets whether to resize the current page to match the template size.
    #[must_use]
    pub const fn with_adjust_page_size(mut self, adjust: bool) -> Self {
        self.adjust_page_size = adjust;
        self
    }
}

#[derive(Debug, Clone)]
struct ImportedPageData {
    reader_id: usize,
    xobject_name: String,
    width: f64,
    height: f64,
    stream: PdfStream,
    /// Each link is shared with the pages it is written on: a URI is copied once.
    external_links: Vec<Rc<ExternalLink>>,
    object_number: Option<u32>,
}

#[derive(Debug, Clone)]
struct CustomTemplateData {
    xobject_name: String,
    buffer: String,
    width: f64,
    height: f64,
    group_xobject: bool,
    saved_w: f64,
    saved_h: f64,
    saved_w_pt: f64,
    saved_h_pt: f64,
    object_number: Option<u32>,
}

#[derive(Debug, Clone)]
struct PageLinkData {
    x_pt: f64,
    y_pt: f64,
    w_pt: f64,
    h_pt: f64,
    /// The link of the template, shared with every page that holds it.
    source: Rc<ExternalLink>,
    quad_points: Vec<f64>,
    object_number: u32,
}

#[derive(Debug, Clone)]
struct OutputPage {
    content: String,
    size_pt: Option<(f64, f64)>,
    rotation: Option<i32>,
    links: Vec<PageLinkData>,
    object_number: u32,
}

/// FPDI PDF importer and minimal FPDF 1.9.0 document writer (`setasign\Fpdi\Fpdi` in PHP).
#[derive(Debug)]
pub struct Fpdi {
    limits: ParserLimits,
    k: f64,
    def_orientation: Orientation,
    cur_orientation: Orientation,
    def_page_size: (f64, f64),
    cur_page_size: (f64, f64),
    w: f64,
    h: f64,
    w_pt: f64,
    h_pt: f64,
    line_width: f64,
    draw_color: String,
    fill_color: String,
    compress: bool,
    pdf_version: (u8, u8),
    metadata: Vec<(String, String)>,
    pages: Vec<OutputPage>,
    closed: bool,
    output_buffer: Vec<u8>,
    /// The `/CreationDate` of the output; the current time in UTC unless it was set.
    creation_date: Option<String>,

    // Source readers & imported pages
    readers: HashMap<usize, PdfReader>,
    reader_keys: HashMap<String, usize>,
    next_reader_id: usize,
    current_reader_id: Option<usize>,

    imported_pages: HashMap<String, ImportedPageData>,
    imported_order: Vec<String>,
    custom_templates: HashMap<String, CustomTemplateData>,
    custom_order: Vec<String>,
    current_template_key: Option<String>,
    next_template_id: usize,
    /// Bytes held for the output so far: imported page streams and template buffers.
    held_bytes: usize,
}

impl Default for Fpdi {
    fn default() -> Self {
        Self::new(Orientation::Portrait, Unit::Mm, PageSize::A4)
    }
}

impl Fpdi {
    /// Creates a new `Fpdi` document (`new Fpdi($orientation, $unit, $size)` in PHP).
    #[must_use]
    pub fn new(orientation: Orientation, unit: Unit, size: PageSize) -> Self {
        let k = unit.points_per_unit();
        let resolved_size = size.resolve_in_units(k).unwrap_or((595.28 / k, 841.89 / k));
        let (w, h) = match orientation {
            Orientation::Portrait => (resolved_size.0, resolved_size.1),
            Orientation::Landscape => (resolved_size.1, resolved_size.0),
        };
        let line_width = 0.567 / k;

        Self {
            limits: ParserLimits::default(),
            k,
            def_orientation: orientation,
            cur_orientation: orientation,
            def_page_size: resolved_size,
            cur_page_size: resolved_size,
            w,
            h,
            w_pt: w * k,
            h_pt: h * k,
            line_width,
            draw_color: "0 G".to_owned(),
            fill_color: "0 g".to_owned(),
            compress: true,
            pdf_version: (1, 3),
            metadata: vec![("Producer".to_owned(), "laravel-rust-pdf-merge".to_owned())],
            pages: Vec::new(),
            closed: false,
            output_buffer: Vec::new(),
            creation_date: None,
            readers: HashMap::new(),
            reader_keys: HashMap::new(),
            next_reader_id: 0,
            current_reader_id: None,
            imported_pages: HashMap::new(),
            imported_order: Vec::new(),
            custom_templates: HashMap::new(),
            custom_order: Vec::new(),
            current_template_key: None,
            next_template_id: 0,
            held_bytes: 0,
        }
    }

    /// Configures security and resource limits for all subsequently loaded source PDFs.
    #[must_use]
    pub fn with_limits(mut self, limits: ParserLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets whether generated page and template streams are Flate-compressed (`FPDF::SetCompression`).
    pub fn set_compression(&mut self, compress: bool) {
        self.compress = compress;
    }

    /// Sets the PDF `/Title` metadata entry (`FPDF::SetTitle`).
    pub fn set_title(&mut self, title: impl Into<String>) {
        self.set_metadata("Title", title.into());
    }

    /// Sets the PDF `/Author` metadata entry (`FPDF::SetAuthor`).
    pub fn set_author(&mut self, author: impl Into<String>) {
        self.set_metadata("Author", author.into());
    }

    /// Sets the PDF `/Subject` metadata entry (`FPDF::SetSubject`).
    pub fn set_subject(&mut self, subject: impl Into<String>) {
        self.set_metadata("Subject", subject.into());
    }

    /// Sets the PDF `/Keywords` metadata entry (`FPDF::SetKeywords`).
    pub fn set_keywords(&mut self, keywords: impl Into<String>) {
        self.set_metadata("Keywords", keywords.into());
    }

    /// Sets the PDF `/Creator` metadata entry (`FPDF::SetCreator`).
    pub fn set_creator(&mut self, creator: impl Into<String>) {
        self.set_metadata("Creator", creator.into());
    }

    /// Fixes the `/CreationDate` of the output (`D:YYYYMMDDHHMMSS`). FPDF writes the current
    /// time there, which this port gives in UTC; a fixed date makes the output repeatable.
    pub fn set_creation_date(&mut self, date: impl Into<String>) {
        self.creation_date = Some(date.into());
    }

    fn set_metadata(&mut self, key: &str, value: String) {
        if let Some((_, existing)) = self.metadata.iter_mut().find(|(k, _)| k == key) {
            *existing = value;
        } else {
            self.metadata.push((key.to_owned(), value));
        }
    }

    /// Returns the current 1-based page count (`FPDF::PageNo`).
    #[must_use]
    pub fn page_no(&self) -> usize {
        self.pages.len()
    }

    /// Releases loaded source readers (`Fpdi::cleanUp`).
    pub fn clean_up(&mut self) {
        self.readers.clear();
        self.reader_keys.clear();
        self.current_reader_id = None;
    }

    fn set_min_pdf_version(&mut self, version: (u8, u8)) {
        if version > self.pdf_version {
            self.pdf_version = version;
        }
    }

    /// Loads a source PDF from raw bytes and returns its page count (`Fpdi::setSourceFile(StreamReader::createByString(...))`).
    pub fn set_source_bytes(&mut self, bytes: impl Into<Vec<u8>>) -> Result<usize> {
        let data = bytes.into();
        let parser = PdfParser::from_bytes_with_limits(data, self.limits.clone())?;
        let reader = PdfReader::new(parser);
        let version = reader.parser().pdf_version()?;
        let page_count = reader.page_count()?;

        let reader_id = self.next_reader_id;
        self.next_reader_id += 1;
        self.readers.insert(reader_id, reader);
        self.current_reader_id = Some(reader_id);
        self.set_min_pdf_version(version);
        Ok(page_count)
    }

    /// Loads a source PDF from a filesystem path and returns its page count (`Fpdi::setSourceFile($path)`).
    pub fn set_source_file(&mut self, path: impl AsRef<Path>) -> Result<usize> {
        let path = path.as_ref();
        let key = fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned();

        if let Some(&existing_id) = self.reader_keys.get(&key) {
            self.current_reader_id = Some(existing_id);
            let reader = self
                .readers
                .get(&existing_id)
                .ok_or_else(|| PdfError::Reader("cached source reader missing".to_owned()))?;
            let version = reader.parser().pdf_version()?;
            let page_count = reader.page_count()?;
            self.set_min_pdf_version(version);
            return Ok(page_count);
        }

        let bytes = fs::read(path)?;
        let count = self.set_source_bytes(bytes)?;
        if let Some(id) = self.current_reader_id {
            self.reader_keys.insert(key, id);
        }
        Ok(count)
    }

    /// Imports a 1-based page from the active source PDF with default options (`CropBox`, transparency group on)
    /// (`Fpdi::importPage`).
    pub fn import_page(&mut self, page_number: usize) -> Result<TemplateId> {
        self.import_page_with_options(page_number, ImportOptions::default())
    }

    /// Imports a 1-based page from the active source PDF with custom [`ImportOptions`] (`Fpdi::importPage`).
    pub fn import_page_with_options(
        &mut self,
        page_number: usize,
        options: ImportOptions,
    ) -> Result<TemplateId> {
        let reader_id = self.current_reader_id.ok_or_else(|| {
            PdfError::InvalidArgument(
                "no source PDF loaded; call set_source_bytes() or set_source_file() first".to_owned(),
            )
        })?;

        let cache_key = format!(
            "{reader_id}|{page_number}|{}|{}|{}",
            u8::from(options.group_xobject),
            u8::from(options.import_external_links),
            options.page_box.as_str()
        );
        if self.imported_pages.contains_key(&cache_key) {
            return Ok(TemplateId(cache_key));
        }

        let reader = self
            .readers
            .get(&reader_id)
            .ok_or_else(|| PdfError::Reader("active source reader not found".to_owned()))?;
        let page = reader.page(page_number)?;

        let bbox = page.boundary(options.page_box, true)?.ok_or_else(|| {
            PdfError::Reader(format!(
                "page doesn't have a boundary box ({})",
                options.page_box.as_str()
            ))
        })?;

        let (width_pt, height_pt) = page
            .width_and_height(options.page_box, true)?
            .ok_or_else(|| PdfError::Reader("unable to compute page dimensions".to_owned()))?;

        let mut dict = PdfDictionary::new();
        dict.insert("Type", PdfValue::Name("XObject".to_owned()));
        dict.insert("Subtype", PdfValue::Name("Form".to_owned()));
        dict.insert("FormType", PdfValue::Integer(1));
        dict.insert("BBox", bbox.to_pdf_array());

        if options.group_xobject {
            let mut group = PdfDictionary::new();
            group.insert("Type", PdfValue::Name("Group".to_owned()));
            group.insert("S", PdfValue::Name("Transparency".to_owned()));
            dict.insert("Group", PdfValue::Dictionary(group));
        }

        if let Some(resources) = page.attribute("Resources", true)? {
            dict.insert("Resources", resources);
        }

        // Compute translation/rotation matrix (exact match with FpdiTrait::importPage)
        let mut a = 1.0_f64;
        let mut b = 0.0_f64;
        let mut c = 0.0_f64;
        let mut d = 1.0_f64;
        let mut e = -bbox.llx();
        let mut f = -bbox.lly();

        let rotation = page.rotation()?;
        if rotation != 0 {
            let neg_rot = -rotation;
            let angle = (neg_rot as f64) * std::f64::consts::PI / 180.0;
            a = angle.cos();
            b = angle.sin();
            c = -b;
            d = a;

            match neg_rot {
                -90 => {
                    e = -bbox.lly();
                    f = bbox.urx();
                }
                -180 => {
                    e = bbox.urx();
                    f = bbox.ury();
                }
                -270 => {
                    e = bbox.ury();
                    f = -bbox.llx();
                }
                _ => {}
            }
        }

        if a != 1.0 || b != 0.0 || c != 0.0 || d != 1.0 || e != 0.0 || f != 0.0 {
            dict.insert(
                "Matrix",
                PdfValue::Array(
                    vec![
                        PdfValue::Real(a),
                        PdfValue::Real(b),
                        PdfValue::Real(c),
                        PdfValue::Real(d),
                        PdfValue::Real(e),
                        PdfValue::Real(f),
                    ]
                    .into(),
                ),
            );
        }

        // Build the Form XObject stream: a page with one content stream passes it through as it
        // is, any other has its content decoded and joined (FpdiTrait::importPage). A page whose
        // content cannot be read gets an empty stream, as in PHP; the limits of this port end the import.
        let parser = reader.parser();
        let stream = match build_imported_page_stream(&page, parser, dict.clone(), self.compress) {
            Ok(stream) => stream,
            Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
            Err(_) => {
                let mut fallback_dict = dict;
                fallback_dict.insert("Length", PdfValue::Integer(0));
                PdfStream::new(fallback_dict, Vec::new())
            }
        };
        self.held_bytes = self.held_bytes.saturating_add(stream.data.len());
        if self.held_bytes > self.limits.max_output_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "streams held for the output exceed {} bytes",
                self.limits.max_output_bytes
            )));
        }

        let external_links: Vec<Rc<ExternalLink>> = if options.import_external_links {
            page.external_links(options.page_box)?
                .into_iter()
                .map(Rc::new)
                .collect()
        } else {
            Vec::new()
        };

        if options.group_xobject {
            self.set_min_pdf_version((1, 4));
        }

        let tpl_num = self.next_template_id;
        self.next_template_id += 1;

        self.imported_pages.insert(
            cache_key.clone(),
            ImportedPageData {
                reader_id,
                xobject_name: format!("TPL{tpl_num}"),
                width: width_pt / self.k,
                height: height_pt / self.k,
                stream,
                external_links,
                object_number: None,
            },
        );
        self.imported_order.push(cache_key.clone());

        Ok(TemplateId(cache_key))
    }

    /// Begins recording a reusable custom Form XObject template (`FpdfTplTrait::beginTemplate`).
    pub fn begin_template(
        &mut self,
        width: Option<f64>,
        height: Option<f64>,
        group_xobject: bool,
    ) -> Result<TemplateId> {
        if self.current_template_key.is_some() {
            return Err(PdfError::InvalidArgument(
                "cannot nest begin_template() calls before end_template()".to_owned(),
            ));
        }
        let w = width.unwrap_or(self.w);
        let h = height.unwrap_or(self.h);
        if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
            return Err(PdfError::InvalidArgument(
                "template width and height must be positive finite numbers".to_owned(),
            ));
        }

        let tpl_num = self.next_template_id;
        self.next_template_id += 1;
        let key = format!("custom:{tpl_num}");

        let mut buffer = format!("2 J\n{:.2} w\n", self.line_width * self.k);
        if self.draw_color != "0 G" {
            buffer.push_str(&self.draw_color);
            buffer.push('\n');
        }
        if self.fill_color != "0 g" {
            buffer.push_str(&self.fill_color);
            buffer.push('\n');
        }
        if group_xobject {
            self.set_min_pdf_version((1, 4));
        }

        let data = CustomTemplateData {
            xobject_name: format!("TPL{tpl_num}"),
            buffer,
            width: w,
            height: h,
            group_xobject,
            saved_w: self.w,
            saved_h: self.h,
            saved_w_pt: self.w_pt,
            saved_h_pt: self.h_pt,
            object_number: None,
        };
        self.custom_templates.insert(key.clone(), data);
        self.custom_order.push(key.clone());
        self.current_template_key = Some(key.clone());

        self.w = w;
        self.h = h;
        self.w_pt = w * self.k;
        self.h_pt = h * self.k;

        Ok(TemplateId(key))
    }

    /// Ends the currently open custom template (`FpdfTplTrait::endTemplate`).
    pub fn end_template(&mut self) -> Option<TemplateId> {
        let key = self.current_template_key.take()?;
        if let Some(tpl) = self.custom_templates.get(&key) {
            self.w = tpl.saved_w;
            self.h = tpl.saved_h;
            self.w_pt = tpl.saved_w_pt;
            self.h_pt = tpl.saved_h_pt;
        }
        Some(TemplateId(key))
    }

    /// Adds a new page to the output document (`FPDF::AddPage`).
    pub fn add_page(
        &mut self,
        orientation: Option<Orientation>,
        size: Option<PageSize>,
        rotation: i32,
    ) -> Result<()> {
        if self.closed {
            return Err(PdfError::Writer("the document is closed".to_owned()));
        }
        if self.current_template_key.is_some() {
            return Err(PdfError::InvalidArgument(
                "pages cannot be added when writing to a template".to_owned(),
            ));
        }
        if rotation % 90 != 0 {
            return Err(PdfError::InvalidArgument(format!(
                "incorrect rotation value: {rotation}"
            )));
        }

        let orient = orientation.unwrap_or(self.def_orientation);
        let sz = match size {
            Some(s) => s.resolve_in_units(self.k)?,
            None => self.def_page_size,
        };

        if orient != self.cur_orientation
            || (sz.0 - self.cur_page_size.0).abs() > 1e-9
            || (sz.1 - self.cur_page_size.1).abs() > 1e-9
        {
            match orient {
                Orientation::Portrait => {
                    self.w = sz.0;
                    self.h = sz.1;
                }
                Orientation::Landscape => {
                    self.w = sz.1;
                    self.h = sz.0;
                }
            }
            self.w_pt = self.w * self.k;
            self.h_pt = self.h * self.k;
            self.cur_orientation = orient;
            self.cur_page_size = sz;
        }

        let size_pt = if orient != self.def_orientation
            || (sz.0 - self.def_page_size.0).abs() > 1e-9
            || (sz.1 - self.def_page_size.1).abs() > 1e-9
        {
            Some((self.w_pt, self.h_pt))
        } else {
            None
        };

        let mut content = format!("2 J\n{:.2} w\n", self.line_width * self.k);
        if self.draw_color != "0 G" {
            content.push_str(&self.draw_color);
            content.push('\n');
        }
        if self.fill_color != "0 g" {
            content.push_str(&self.fill_color);
            content.push('\n');
        }

        self.pages.push(OutputPage {
            content,
            size_pt,
            rotation: if rotation != 0 { Some(rotation) } else { None },
            links: Vec::new(),
            object_number: 0,
        });

        Ok(())
    }

    /// Updates the format and orientation of the current page (`FpdfTplTrait::setPageFormat`).
    pub fn set_page_format(&mut self, size: PageSize, orientation: Orientation) -> Result<()> {
        if self.current_template_key.is_some() {
            return Err(PdfError::InvalidArgument(
                "the page format cannot be changed when writing to a template".to_owned(),
            ));
        }
        if self.pages.is_empty() {
            return Err(PdfError::Writer("no page has been added yet".to_owned()));
        }
        let sz = size.resolve_in_units(self.k)?;
        if orientation != self.cur_orientation
            || (sz.0 - self.cur_page_size.0).abs() > 1e-9
            || (sz.1 - self.cur_page_size.1).abs() > 1e-9
        {
            match orientation {
                Orientation::Portrait => {
                    self.w = sz.0;
                    self.h = sz.1;
                }
                Orientation::Landscape => {
                    self.w = sz.1;
                    self.h = sz.0;
                }
            }
            self.w_pt = self.w * self.k;
            self.h_pt = self.h * self.k;
            self.cur_orientation = orientation;
            self.cur_page_size = sz;

            if let Some(page) = self.pages.last_mut() {
                page.size_pt = Some((self.w_pt, self.h_pt));
            }
        }
        Ok(())
    }

    /// Computes the size and orientation of a template or imported page (`Fpdi::getTemplateSize`).
    pub fn get_template_size(
        &self,
        tpl: &TemplateId,
        width: Option<f64>,
        height: Option<f64>,
    ) -> Result<TemplateSize> {
        let (base_w, base_h) = if let Some(ct) = self.custom_templates.get(&tpl.0) {
            (ct.width, ct.height)
        } else if let Some(ip) = self.imported_pages.get(&tpl.0) {
            (ip.width, ip.height)
        } else {
            return Err(PdfError::InvalidArgument(
                "template or imported page does not exist".to_owned(),
            ));
        };

        let (mut w, mut h) = match (width, height) {
            (None, None) => (base_w, base_h),
            (None, Some(hv)) => (hv * base_w / base_h, hv),
            (Some(wv), None) => (wv, wv * base_h / base_w),
            (Some(wv), Some(hv)) => (wv, hv),
        };

        if !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
            return Err(PdfError::InvalidArgument(
                "width or height parameter needs to be larger than zero".to_owned(),
            ));
        }

        // Preserve exact arithmetic consistency with PHP
        if width.is_none() && height.is_none() {
            w = base_w;
            h = base_h;
        }

        let orientation = if w > h {
            Orientation::Landscape
        } else {
            Orientation::Portrait
        };

        Ok(TemplateSize {
            width: w,
            height: h,
            orientation,
        })
    }

    /// Places an imported page or custom template onto the current page or open template
    /// (`Fpdi::useTemplate` / `Fpdi::useImportedPage`).
    pub fn use_template(&mut self, tpl: &TemplateId, options: UseTemplateOptions) -> Result<TemplateSize> {
        let is_imported = self.imported_pages.contains_key(&tpl.0);
        let is_custom = self.custom_templates.contains_key(&tpl.0);
        if !is_imported && !is_custom {
            return Err(PdfError::InvalidArgument(
                "template or imported page does not exist".to_owned(),
            ));
        }

        let original_size = self.get_template_size(tpl, None, None)?;
        let new_size = self.get_template_size(tpl, options.width, options.height)?;

        if options.adjust_page_size {
            self.set_page_format(
                PageSize::Custom(new_size.width, new_size.height),
                new_size.orientation,
            )?;
        }

        let scale_x = new_size.width / original_size.width;
        let scale_y = new_size.height / original_size.height;
        let x_pt = options.x * self.k;
        let y_pt = options.y * self.k;
        let new_height_pt = new_size.height * self.k;

        let xobj_name = if is_imported {
            self.imported_pages
                .get(&tpl.0)
                .map(|p| p.xobject_name.clone())
                .unwrap_or_default()
        } else {
            self.custom_templates
                .get(&tpl.0)
                .map(|t| t.xobject_name.clone())
                .unwrap_or_default()
        };

        let cmd = format!(
            "q 0 J 1 w 0 j 0 G 0 g {:.4} 0 0 {:.4} {:.4} {:.4} cm /{xobj_name} Do Q",
            scale_x,
            scale_y,
            x_pt,
            self.h_pt - y_pt - new_height_pt
        );
        self.write_content_line(&cmd)?;

        // Place imported external links if writing onto a page
        if is_imported && self.current_template_key.is_none() {
            let ext_links = self
                .imported_pages
                .get(&tpl.0)
                .map(|p| p.external_links.clone())
                .unwrap_or_default();
            if !ext_links.is_empty() {
                let k = self.k;
                let h_pt = self.h_pt;
                if let Some(page) = self.pages.last_mut() {
                    for ext in ext_links {
                        let lx = options.x + ext.rect.llx() / k * scale_x;
                        let ly =
                            options.y + new_size.height - (ext.rect.lly() + ext.rect.height()) / k * scale_y;
                        let lw = ext.rect.width() / k * scale_x;
                        let lh = ext.rect.height() / k * scale_y;

                        let mut quad_points = Vec::with_capacity(ext.quad_points.len());
                        for pair in ext.quad_points.as_chunks::<2>().0 {
                            quad_points.push(x_pt + pair[0] * scale_x);
                            quad_points.push(h_pt - y_pt - new_height_pt + pair[1] * scale_y);
                        }

                        page.links.push(PageLinkData {
                            x_pt: lx * k,
                            y_pt: h_pt - ly * k,
                            w_pt: lw * k,
                            h_pt: lh * k,
                            source: Rc::clone(&ext),
                            quad_points,
                            object_number: 0,
                        });
                    }
                }
            }
        }

        Ok(new_size)
    }

    /// Appends a raw PDF content operator line to the current page or open template.
    pub fn write_content_line(&mut self, line: &str) -> Result<()> {
        if let Some(ref tpl_key) = self.current_template_key
            && let Some(tpl) = self.custom_templates.get_mut(tpl_key)
        {
            let added = line.len() + 1;
            tpl.buffer.push_str(line);
            tpl.buffer.push('\n');
            self.held_bytes = self.held_bytes.saturating_add(added);
            if self.held_bytes > self.limits.max_output_bytes {
                tpl.buffer.truncate(tpl.buffer.len() - added);
                self.held_bytes -= added;
                return Err(PdfError::LimitExceeded(format!(
                    "streams held for the output exceed {} bytes",
                    self.limits.max_output_bytes
                )));
            }
            return Ok(());
        }
        if self.closed {
            return Err(PdfError::Writer("the document is closed".to_owned()));
        }
        let page = self
            .pages
            .last_mut()
            .ok_or_else(|| PdfError::Writer("no page has been added yet".to_owned()))?;
        page.content.push_str(line);
        page.content.push('\n');
        Ok(())
    }

    /// Finalizes and returns the complete PDF document bytes (`Fpdi::Output('S')`).
    pub fn output(&mut self) -> Result<Vec<u8>> {
        if !self.closed {
            if self.current_template_key.is_some() {
                return Err(PdfError::Writer(
                    "cannot output document while a custom template is still open".to_owned(),
                ));
            }
            if self.pages.is_empty() {
                self.add_page(None, None, 0)?;
            }
            self.end_doc()?;
        }
        Ok(self.output_buffer.clone())
    }

    /// Writes the finalized PDF document to a local file (`Fpdi::Output('F', $path)`).
    pub fn output_to_file(&mut self, path: impl AsRef<Path>) -> Result<()> {
        if !self.closed {
            self.output()?;
        }
        fs::write(path, &self.output_buffer)?;
        Ok(())
    }

    fn end_doc(&mut self) -> Result<()> {
        let mut writer = PdfOutputWriter::new(self.limits.max_object_count, self.limits.max_output_bytes);

        // 1. Header
        writer.put_line(&format!("%PDF-{}.{}", self.pdf_version.0, self.pdf_version.1));

        // 2. Pre-assign page & link annotation object numbers (matching FPDF::_putpages)
        let mut next_n: u32 = 2; // 1 = Pages root, 2 = Resources dict
        for page in &mut self.pages {
            next_n += 1;
            page.object_number = next_n;
            next_n += 1; // content stream object
            for link in &mut page.links {
                next_n += 1;
                link.object_number = next_n;
            }
        }
        writer.n = 2;

        // 3. Write each page object, content stream, and link annotations
        let compress = self.compress;
        for page in &self.pages {
            let page_obj_num = page.object_number;
            writer.new_obj(Some(page_obj_num))?;
            writer.put_line("<</Type /Page");
            writer.put_line("/Parent 1 0 R");
            if let Some((w_pt, h_pt)) = page.size_pt {
                writer.put_line(&format!("/MediaBox [0 0 {w_pt:.2} {h_pt:.2}]"));
            }
            if let Some(rot) = page.rotation {
                writer.put_line(&format!("/Rotate {rot}"));
            }
            writer.put_line("/Resources 2 0 R");
            if !page.links.is_empty() {
                let mut annots = String::from("/Annots [");
                for link in &page.links {
                    annots.push_str(&format!("{} 0 R ", link.object_number));
                }
                annots.push(']');
                writer.put_line(&annots);
            }
            writer.put_line(&format!("/Contents {} 0 R>>", page_obj_num + 1));
            writer.put_line("endobj");

            // Content stream
            writer.put_stream_object(page.content.as_bytes(), compress)?;

            // Link annotations
            for link in &page.links {
                writer.new_obj(Some(link.object_number))?;
                let rect = format!(
                    "{:.2} {:.2} {:.2} {:.2}",
                    link.x_pt,
                    link.y_pt,
                    link.x_pt + link.w_pt,
                    link.y_pt - link.h_pt
                );
                writer.put_raw(&format!("<</Type /Annot /Subtype /Link /Rect [{rect}]"));
                // FPDI writes the URI as the document holds it (`FpdfTrait::_putlinks`).
                writer.put_raw("/A <</S /URI /URI (");
                writer.append(&fpdf_escape_bytes(&link.source.uri));
                writer.put_line(")>>");
                for (k, v) in link.source.extra_entries.iter() {
                    writer.put_raw(&format!("/{k} "));
                    writer.write_direct_value(v)?;
                }
                if !link.quad_points.is_empty() {
                    let mut qp = String::from("/QuadPoints[");
                    for val in &link.quad_points {
                        qp.push_str(&format!("{val:.2} "));
                    }
                    qp.push(']');
                    writer.put_line(&qp);
                }
                writer.put_line(">>");
                writer.put_line("endobj");
            }
        }

        // 4. Write Pages root (object 1)
        writer.new_obj(Some(1))?;
        writer.put_line("<</Type /Pages");
        let mut kids = String::from("/Kids [");
        for page in &self.pages {
            kids.push_str(&format!("{} 0 R ", page.object_number));
        }
        kids.push(']');
        writer.put_line(&kids);
        writer.put_line(&format!("/Count {}", self.pages.len()));
        let (def_w, def_h) = match self.def_orientation {
            Orientation::Portrait => (self.def_page_size.0, self.def_page_size.1),
            Orientation::Landscape => (self.def_page_size.1, self.def_page_size.0),
        };
        writer.put_line(&format!(
            "/MediaBox [0 0 {:.2} {:.2}]",
            def_w * self.k,
            def_h * self.k
        ));
        writer.put_line(">>");
        writer.put_line("endobj");

        // 5. Write custom templates (FpdfTpl)
        for key in &self.custom_order {
            if let Some(tpl) = self.custom_templates.get_mut(key) {
                let obj_num = writer.new_obj(None)?;
                tpl.object_number = Some(obj_num);
                writer.put_line("<</Type /XObject /Subtype /Form /FormType 1");
                writer.put_line(&format!(
                    "/BBox[0 0 {:.2} {:.2}]",
                    tpl.width * self.k,
                    tpl.height * self.k
                ));
                writer.put_line("/Resources 2 0 R");
                let stream_bytes = if compress {
                    writer.put_line("/Filter/FlateDecode");
                    zlib_compress(tpl.buffer.as_bytes())?
                } else {
                    tpl.buffer.as_bytes().to_vec()
                };
                writer.put_line(&format!("/Length {}", stream_bytes.len()));
                if tpl.group_xobject {
                    writer.put_line("/Group <</Type/Group/S/Transparency>>");
                }
                writer.put_line(">>");
                writer.put_stream_bytes(&stream_bytes);
                writer.put_line("endobj");
            }
        }

        // 6. Write imported pages + transitively copied source indirect objects
        let mut object_maps: HashMap<usize, HashMap<u32, u32>> = HashMap::new();
        let mut objects_to_copy: HashMap<usize, Vec<u32>> = HashMap::new();

        for key in &self.imported_order {
            if let Some(page_data) = self.imported_pages.get_mut(key) {
                let obj_num = writer.new_obj(None)?;
                page_data.object_number = Some(obj_num);
                let rid = page_data.reader_id;
                let obj_map = object_maps.entry(rid).or_default();
                let copy_queue = objects_to_copy.entry(rid).or_default();
                writer.write_pdf_stream(&page_data.stream, obj_map, copy_queue)?;
                writer.put_line("endobj");
            }
        }

        let mut reader_ids: Vec<usize> = objects_to_copy.keys().copied().collect();
        reader_ids.sort_unstable();
        for rid in reader_ids {
            let Some(reader) = self.readers.get(&rid) else {
                continue;
            };
            let parser = reader.parser();
            let obj_map = object_maps.entry(rid).or_default();
            let copy_queue = objects_to_copy.entry(rid).or_default();

            while let Some(src_obj_num) = copy_queue.pop() {
                let dest_num = match obj_map.get(&src_obj_num).copied() {
                    Some(n) => n,
                    None => continue,
                };
                let value = match parser.object_rc(src_obj_num) {
                    Ok(object) => object.value.clone(),
                    Err(PdfError::CrossReference(_)) => PdfValue::Null,
                    Err(e) => return Err(e),
                };
                writer.new_obj(Some(dest_num))?;
                writer.write_pdf_value(&value, obj_map, copy_queue)?;
                if !matches!(
                    value,
                    PdfValue::Array(_) | PdfValue::Dictionary(_) | PdfValue::Token(_) | PdfValue::Stream(_)
                ) {
                    writer.put_raw("\n");
                }
                writer.put_line("endobj");
            }
        }
        // The document is written: the streams it was built from are no longer needed.
        self.held_bytes = 0;
        for page in self.imported_pages.values_mut() {
            page.stream.data = Vec::new();
        }
        for template in self.custom_templates.values_mut() {
            template.buffer.clear();
            template.buffer.shrink_to_fit();
        }

        // 7. Write Resource dictionary (object 2)
        writer.new_obj(Some(2))?;
        writer.put_line("<<");
        writer.put_line("/ProcSet [/PDF /Text /ImageB /ImageC /ImageI]");
        writer.put_line("/Font <<");
        writer.put_line(">>");
        writer.put_line("/XObject <<");
        for key in &self.imported_order {
            if let Some(ip) = self.imported_pages.get(key)
                && let Some(n) = ip.object_number
            {
                writer.put_line(&format!("/{} {} 0 R", ip.xobject_name, n));
            }
        }
        for key in &self.custom_order {
            if let Some(ct) = self.custom_templates.get(key)
                && let Some(n) = ct.object_number
            {
                writer.put_line(&format!("/{} {} 0 R", ct.xobject_name, n));
            }
        }
        writer.put_line(">>");
        writer.put_line(">>");
        writer.put_line("endobj");

        // 8. Info object
        let info_obj = writer.new_obj(None)?;
        writer.put_line("<<");
        for (k, v) in &self.metadata {
            writer.put_line(&format!("/{k} {}", fpdf_text_string(v)));
        }
        // FPDF adds the date after the other entries, as `date('YmdHis')` gives it.
        let creation_date = self.creation_date.clone().unwrap_or_else(utc_date_and_time);
        writer.put_line(&format!("/CreationDate ({creation_date})"));
        writer.put_line(">>");
        writer.put_line("endobj");

        // 9. Catalog object
        let catalog_obj = writer.new_obj(None)?;
        writer.put_line("<<");
        writer.put_line("/Type /Catalog");
        writer.put_line("/Pages 1 0 R");
        writer.put_line(">>");
        writer.put_line("endobj");

        // 10. Cross-reference table & trailer
        writer.check_size()?;
        let xref_offset = writer.buf.len();
        let total_objs = writer.n;
        writer.put_line("xref");
        writer.put_line(&format!("0 {}", total_objs + 1));
        writer.put_line("0000000000 65535 f ");
        for i in 1..=total_objs {
            let off = writer.offsets.get(&i).copied().unwrap_or(0);
            writer.put_line(&format!("{off:010} 00000 n "));
        }
        writer.put_line("trailer");
        writer.put_line("<<");
        writer.put_line(&format!("/Size {}", total_objs + 1));
        writer.put_line(&format!("/Root {catalog_obj} 0 R"));
        writer.put_line(&format!("/Info {info_obj} 0 R"));
        writer.put_line(">>");
        writer.put_line("startxref");
        writer.put_line(&xref_offset.to_string());
        writer.put_line("%%EOF");

        self.output_buffer = writer.buf;
        self.closed = true;
        self.clean_up();
        Ok(())
    }
}

fn build_imported_page_stream(
    page: &crate::reader::Page<'_>,
    parser: &PdfParser,
    mut dict: PdfDictionary,
    compress: bool,
) -> Result<PdfStream> {
    let empty = |dict: PdfDictionary| {
        let mut dict = dict;
        dict.insert("Length", PdfValue::Integer(0));
        Ok(PdfStream::new(dict, Vec::new()))
    };

    // PHP catches every FPDI exception from here on and imports the page with empty content.
    let contents_value = match page.own_entry("Contents") {
        Ok(Some(entry)) => match crate::reader::entry_value(&entry) {
            Ok(value) => value.clone(),
            Err(_) => return empty(dict),
        },
        // Without /Contents the page has no content, which PHP handles like any other.
        _ => PdfValue::Null,
    };
    let contents = match parser.resolve_node(&contents_value) {
        Ok(contents) => contents,
        Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
        Err(_) => return empty(dict),
    };
    let contents = contents.value();

    // A single stream is passed through with its filters (FpdiTrait::importPage).
    let only_item = match contents {
        PdfValue::Array(items) if items.len() == 1 => match parser.resolve_node(&items[0]) {
            Ok(resolved) => Some(resolved),
            Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
            Err(_) => return empty(dict),
        },
        _ => None,
    };
    let single_stream: Option<&PdfStream> = match contents {
        PdfValue::Stream(stream) => Some(stream),
        PdfValue::Array(items) if items.len() == 1 => {
            match only_item.as_ref().map(|resolved| resolved.value()) {
                Some(PdfValue::Stream(stream)) => Some(stream),
                // PHP asks the item for a dictionary it does not have.
                _ => return empty(dict),
            }
        }
        _ => None,
    };
    if let Some(stream) = single_stream {
        if let Some(filter) = stream.dict.get("Filter")
            && !filter.is_null()
        {
            dict.insert("Filter", filter.clone());
        }
        if let Some(dp) = stream.dict.get("DecodeParms")
            && !dp.is_null()
        {
            dict.insert("DecodeParms", dp.clone());
        }
        // PHP writes the resolved /Length into the copy. The stream itself is kept as it was
        // read: one without `endstream` fails when it is written, as it does in PHP.
        let length = match stream.dict.get("Length") {
            Some(length) => match parser.resolve(length) {
                Ok(length) => length,
                Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
                Err(_) => return empty(dict),
            },
            None => PdfValue::Null,
        };
        dict.insert("Length", length);
        if stream.is_unextractable() {
            return Ok(PdfStream::unextractable(dict));
        }
        return Ok(PdfStream::new(dict, stream.data.clone()));
    }

    // Several streams: decode and join them, compressed again when asked for
    let unfiltered = match page.content_stream() {
        Ok(unfiltered) => unfiltered,
        Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
        Err(_) => return empty(dict),
    };
    let final_bytes = if compress {
        zlib_compress(&unfiltered)?
    } else {
        unfiltered
    };
    // PHP writes /Length first and /Filter after it.
    dict.insert("Length", PdfValue::Integer(final_bytes.len() as i64));
    if compress {
        dict.insert("Filter", PdfValue::Name("FlateDecode".to_owned()));
    }
    Ok(PdfStream::new(dict, final_bytes))
}

fn zlib_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(data)
        .map_err(|e| PdfError::Writer(format!("zlib compression failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| PdfError::Writer(format!("zlib finish failed: {e}")))
}

struct PdfOutputWriter {
    buf: Vec<u8>,
    n: u32,
    offsets: HashMap<u32, usize>,
    max_objects: usize,
    max_bytes: usize,
    /// Set once the output passed `max_bytes`; every later write does nothing.
    too_large: bool,
}

impl PdfOutputWriter {
    fn new(max_objects: usize, max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            n: 0,
            offsets: HashMap::new(),
            max_objects,
            max_bytes,
            too_large: false,
        }
    }

    /// Appends bytes unless they would take the output past `max_bytes`.
    fn append(&mut self, bytes: &[u8]) {
        if self.too_large || self.buf.len() + bytes.len() > self.max_bytes {
            self.too_large = true;
            return;
        }
        self.buf.extend_from_slice(bytes);
    }

    fn put_line(&mut self, s: &str) {
        let mut line = Vec::with_capacity(s.len() + 1);
        line.extend_from_slice(s.as_bytes());
        line.push(b'\n');
        self.append(&line);
    }

    fn put_raw(&mut self, s: &str) {
        self.append(s.as_bytes());
    }

    fn put_stream_bytes(&mut self, data: &[u8]) {
        self.put_line("stream");
        self.append(data);
        self.append(b"\n");
        self.put_line("endstream");
    }

    /// Fails once the output passed its size limit, so that writing stops there.
    fn check_size(&self) -> Result<()> {
        if self.too_large {
            return Err(PdfError::LimitExceeded(format!(
                "output PDF exceeds maximum size of {} bytes",
                self.max_bytes
            )));
        }
        Ok(())
    }

    fn new_obj(&mut self, explicit: Option<u32>) -> Result<u32> {
        self.check_size()?;
        let obj_num = match explicit {
            Some(num) => {
                if num > self.n {
                    self.n = num;
                }
                num
            }
            None => {
                self.n = self
                    .n
                    .checked_add(1)
                    .ok_or_else(|| PdfError::LimitExceeded("PDF object number overflow".to_owned()))?;
                self.n
            }
        };
        if self.offsets.len() >= self.max_objects {
            return Err(PdfError::LimitExceeded(format!(
                "output PDF object count exceeds maximum ({})",
                self.max_objects
            )));
        }
        self.offsets.insert(obj_num, self.buf.len());
        self.put_line(&format!("{obj_num} 0 obj"));
        Ok(obj_num)
    }

    fn put_stream_object(&mut self, data: &[u8], compress: bool) -> Result<u32> {
        let (entries, payload) = if compress {
            let compressed = zlib_compress(data)?;
            (
                format!("/Filter /FlateDecode /Length {}", compressed.len()),
                compressed,
            )
        } else {
            (format!("/Length {}", data.len()), data.to_vec())
        };
        let n = self.new_obj(None)?;
        self.put_line(&format!("<<{entries}>>"));
        self.put_stream_bytes(&payload);
        self.put_line("endobj");
        Ok(n)
    }

    fn write_direct_value(&mut self, val: &PdfValue) -> Result<()> {
        let mut empty_map = HashMap::new();
        let mut empty_queue = Vec::new();
        self.write_pdf_value(val, &mut empty_map, &mut empty_queue)
    }

    fn write_pdf_stream(
        &mut self,
        stream: &PdfStream,
        object_map: &mut HashMap<u32, u32>,
        copy_queue: &mut Vec<u32>,
    ) -> Result<()> {
        self.write_pdf_dict(&stream.dict, object_map, copy_queue)?;
        self.put_stream_bytes(stream.raw()?);
        Ok(())
    }

    fn write_pdf_dict(
        &mut self,
        dict: &PdfDictionary,
        object_map: &mut HashMap<u32, u32>,
        copy_queue: &mut Vec<u32>,
    ) -> Result<()> {
        self.put_raw("<<");
        for (k, v) in dict.iter() {
            self.put_raw(&format!("/{k} "));
            self.write_pdf_value(v, object_map, copy_queue)?;
        }
        self.put_line(">>");
        Ok(())
    }

    fn write_pdf_value(
        &mut self,
        val: &PdfValue,
        object_map: &mut HashMap<u32, u32>,
        copy_queue: &mut Vec<u32>,
    ) -> Result<()> {
        match val {
            PdfValue::Integer(n) => {
                self.put_raw(&format!("{n} "));
            }
            PdfValue::Real(f) => {
                let s = format_pdf_real(*f);
                self.put_raw(&s);
                self.put_raw(" ");
            }
            PdfValue::Name(name) => {
                self.put_raw("/");
                self.put_raw(name);
                self.put_raw(" ");
            }
            PdfValue::LiteralString(bytes) => {
                self.append(b"(");
                self.append(bytes);
                self.append(b")");
            }
            PdfValue::HexString(hex) => {
                self.put_raw("<");
                self.put_raw(hex);
                self.put_raw(">");
            }
            PdfValue::Boolean(b) => {
                self.put_raw(if *b { "true " } else { "false " });
            }
            PdfValue::Null => {
                self.put_raw("null ");
            }
            PdfValue::Token(tok) => {
                self.put_line(tok);
            }
            PdfValue::Array(items) => {
                self.put_raw("[");
                for entry in items.iter() {
                    self.write_pdf_value(entry, object_map, copy_queue)?;
                }
                self.put_line("]");
            }
            PdfValue::Dictionary(dict) => {
                self.write_pdf_dict(dict, object_map, copy_queue)?;
            }
            PdfValue::Stream(stream) => {
                self.write_pdf_stream(stream, object_map, copy_queue)?;
            }
            PdfValue::IndirectRef(PdfIndirectRef { object_number, .. }) => {
                let mapped = if let Some(&dest) = object_map.get(object_number) {
                    dest
                } else {
                    if object_map.len() >= self.max_objects {
                        return Err(PdfError::LimitExceeded(format!(
                            "copied indirect object count exceeds maximum ({})",
                            self.max_objects
                        )));
                    }
                    self.n = self
                        .n
                        .checked_add(1)
                        .ok_or_else(|| PdfError::LimitExceeded("PDF object number overflow".to_owned()))?;
                    let dest = self.n;
                    object_map.insert(*object_number, dest);
                    copy_queue.push(*object_number);
                    dest
                };
                self.put_raw(&format!("{mapped} 0 R "));
            }
            PdfValue::IndirectObject(obj) => {
                self.write_pdf_value(&obj.value, object_map, copy_queue)?;
            }
        }
        Ok(())
    }
}

/// The current date and time in UTC, as FPDF writes the creation date: PHP's `date('YmdHisO')`,
/// which ends in the offset from UTC.
fn utc_date_and_time() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    let time = seconds % 86_400;
    format!(
        "D:{year:04}{month:02}{day:02}{:02}{:02}{:02}+00'00'",
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}

/// The year, month and day of a count of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_pointer = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_pointer + 2) / 5 + 1;
    let month = if month_pointer < 10 {
        month_pointer + 3
    } else {
        month_pointer - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// A real as FPDI's writer prints it: five decimals with the trailing zeros and the point
/// removed. A negative value that small it rounds to nothing keeps its sign (`-0`); a negative
/// zero does not.
fn format_pdf_real(v: f64) -> String {
    if !v.is_finite() || v == 0.0 {
        return "0".to_owned();
    }
    let s = format!("{v:.5}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn fpdf_escape_string(s: &str) -> String {
    String::from_utf8_lossy(&fpdf_escape_bytes(s.as_bytes())).into_owned()
}

/// Escapes what FPDF's `_escape` escapes in a literal string: a backslash, both parentheses
/// and a carriage return.
fn fpdf_escape_bytes(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for &b in s {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'(' => out.extend_from_slice(b"\\("),
            b')' => out.extend_from_slice(b"\\)"),
            b'\r' => out.extend_from_slice(b"\\r"),
            other => out.push(other),
        }
    }
    out
}

fn fpdf_text_string(s: &str) -> String {
    if s.is_ascii() {
        format!("({})", fpdf_escape_string(s))
    } else {
        // UTF-16BE with BOM hex string for non-ASCII metadata (valid PDF 1.3+)
        let mut hex = String::from("<FEFF");
        for code_unit in s.encode_utf16() {
            hex.push_str(&format!("{code_unit:04X}"));
        }
        hex.push('>');
        hex
    }
}

#[cfg(test)]
mod tests {
    use super::{civil_from_days, utc_date_and_time};

    #[test]
    fn days_since_1970_give_the_calendar_date() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_813), (2026, 12, 26));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn the_creation_date_has_the_form_fpdf_writes() {
        let date = utc_date_and_time();
        assert_eq!(date.len(), "D:20261226210059+00'00'".len(), "{date}");
        assert!(date.starts_with("D:20") && date.ends_with("+00'00'"), "{date}");
        assert!(date[2..16].bytes().all(|byte| byte.is_ascii_digit()), "{date}");
    }
}
