//! High-level PDF reader, page tree traversal, boundaries, geometry, and link extraction.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfReader/*`, `src/GraphicsState.php`,
//! and `src/Math/*`.

use std::cell::RefCell;
use std::collections::HashSet;

use crate::error::{PdfError, Result};
use crate::filters::decode_ascii_hex;
use crate::parser::PdfParser;
use crate::types::{PdfDictionary, PdfIndirectObject, PdfValue, unescape_pdf_string};

/// Standard PDF page boundary boxes (`PageBoundaries` in PHP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PageBoundary {
    /// Physical medium boundary (`PageBoundaries::MEDIA_BOX`).
    MediaBox,
    /// Visible/printable region (`PageBoundaries::CROP_BOX`).
    CropBox,
    /// Production bleed region (`PageBoundaries::BLEED_BOX`).
    BleedBox,
    /// Finished trimmed page region (`PageBoundaries::TRIM_BOX`).
    TrimBox,
    /// Meaningful page content extent (`PageBoundaries::ART_BOX`).
    ArtBox,
}

impl PageBoundary {
    /// All five standard PDF page boundary boxes in canonical order (`PageBoundaries::$all`).
    pub const ALL: [Self; 5] = [
        Self::MediaBox,
        Self::CropBox,
        Self::BleedBox,
        Self::TrimBox,
        Self::ArtBox,
    ];

    /// Parses a boundary box name, tolerating a leading `/` for FPDI 1 compatibility.
    pub fn from_name(name: &str) -> Result<Self> {
        let trimmed = name.trim_start_matches('/');
        match trimmed {
            "MediaBox" => Ok(Self::MediaBox),
            "CropBox" => Ok(Self::CropBox),
            "BleedBox" => Ok(Self::BleedBox),
            "TrimBox" => Ok(Self::TrimBox),
            "ArtBox" => Ok(Self::ArtBox),
            _ => Err(PdfError::InvalidArgument(format!(
                "invalid page boundary box name: \"{trimmed}\""
            ))),
        }
    }

    /// Returns the PDF dictionary key name (without leading `/`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MediaBox => "MediaBox",
            Self::CropBox => "CropBox",
            Self::BleedBox => "BleedBox",
            Self::TrimBox => "TrimBox",
            Self::ArtBox => "ArtBox",
        }
    }
}

/// A normalized PDF rectangle with `(llx <= urx, lly <= ury)` (`Rectangle` in PHP).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rectangle {
    llx: f64,
    lly: f64,
    urx: f64,
    ury: f64,
}

impl Rectangle {
    /// Constructs a rectangle from two opposite corners, normalizing lower-left and upper-right.
    #[must_use]
    pub fn new(ax: f64, ay: f64, bx: f64, by: f64) -> Self {
        Self {
            llx: ax.min(bx),
            lly: ay.min(by),
            urx: ax.max(bx),
            ury: ay.max(by),
        }
    }

    /// Constructs a rectangle from a 4-element PDF numeric array (`Rectangle::byPdfArray` in PHP).
    pub fn from_pdf_array(value: &PdfValue, parser: &PdfParser) -> Result<Self> {
        let resolved = parser.resolve(value)?;
        let arr = resolved.as_array()?;
        if arr.len() != 4 {
            return Err(PdfError::Type(format!(
                "rectangle array must have 4 elements, got {}",
                arr.len()
            )));
        }
        let ax = parser.resolve(&arr[0])?.as_f64()?;
        let ay = parser.resolve(&arr[1])?.as_f64()?;
        let bx = parser.resolve(&arr[2])?.as_f64()?;
        let by = parser.resolve(&arr[3])?.as_f64()?;
        Ok(Self::new(ax, ay, bx, by))
    }

    /// Lower-left X coordinate (`Rectangle::getLlx`).
    #[must_use]
    pub const fn llx(&self) -> f64 {
        self.llx
    }

    /// Lower-left Y coordinate (`Rectangle::getLly`).
    #[must_use]
    pub const fn lly(&self) -> f64 {
        self.lly
    }

    /// Upper-right X coordinate (`Rectangle::getUrx`).
    #[must_use]
    pub const fn urx(&self) -> f64 {
        self.urx
    }

    /// Upper-right Y coordinate (`Rectangle::getUry`).
    #[must_use]
    pub const fn ury(&self) -> f64 {
        self.ury
    }

    /// Width (`urx - llx`, `Rectangle::getWidth`).
    #[must_use]
    pub fn width(&self) -> f64 {
        self.urx - self.llx
    }

    /// Height (`ury - lly`, `Rectangle::getHeight`).
    #[must_use]
    pub fn height(&self) -> f64 {
        self.ury - self.lly
    }

    /// Returns `[llx, lly, urx, ury]` (`Rectangle::toArray`).
    #[must_use]
    pub const fn to_array(&self) -> [f64; 4] {
        [self.llx, self.lly, self.urx, self.ury]
    }

    /// Converts to a 4-element [`PdfValue::Array`] (`Rectangle::toPdfArray`).
    #[must_use]
    pub fn to_pdf_array(&self) -> PdfValue {
        PdfValue::Array(vec![
            num_to_pdf_value(self.llx),
            num_to_pdf_value(self.lly),
            num_to_pdf_value(self.urx),
            num_to_pdf_value(self.ury),
        ])
    }
}

fn num_to_pdf_value(v: f64) -> PdfValue {
    if v.fract() == 0.0 && v >= i64::MIN as f64 && v <= i64::MAX as f64 {
        PdfValue::Integer(v as i64)
    } else {
        PdfValue::Real(v)
    }
}

/// 2D affine transformation matrix `[a, b, c, d, e, f]` (`setasign\Fpdi\Math\Matrix`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Matrix2D {
    a: f64,
    b: f64,
    c: f64,
    d: f64,
    e: f64,
    f: f64,
}

impl Default for Matrix2D {
    fn default() -> Self {
        Self::identity()
    }
}

impl Matrix2D {
    /// Identity matrix `[1, 0, 0, 1, 0, 0]`.
    #[must_use]
    pub const fn identity() -> Self {
        Self {
            a: 1.0,
            b: 0.0,
            c: 0.0,
            d: 1.0,
            e: 0.0,
            f: 0.0,
        }
    }

    /// Creates a 2D affine matrix from its six elements.
    #[must_use]
    pub const fn new(a: f64, b: f64, c: f64, d: f64, e: f64, f: f64) -> Self {
        Self { a, b, c, d, e, f }
    }

    /// Returns `[a, b, c, d, e, f]`.
    #[must_use]
    pub const fn values(&self) -> [f64; 6] {
        [self.a, self.b, self.c, self.d, self.e, self.f]
    }

    /// Multiplies `self` by `by` (`Matrix::multiply` in PHP).
    #[must_use]
    pub fn multiply(&self, by: &Self) -> Self {
        Self {
            a: self.a * by.a + self.b * by.c,
            b: self.a * by.b + self.b * by.d,
            c: self.c * by.a + self.d * by.c,
            d: self.c * by.b + self.d * by.d,
            e: self.e * by.a + self.f * by.c + by.e,
            f: self.e * by.b + self.f * by.d + by.f,
        }
    }

    /// Transforms a 2D point `(x, y)` (`Vector::multiplyWithMatrix` in PHP).
    #[must_use]
    pub fn transform_point(&self, x: f64, y: f64) -> (f64, f64) {
        (x * self.a + y * self.c + self.e, x * self.b + y * self.d + self.f)
    }
}

/// Simple graphics state holding a current transformation matrix (`GraphicsState` in PHP).
#[derive(Debug, Clone, Default)]
pub struct GraphicsState {
    ctm: Matrix2D,
}

impl GraphicsState {
    /// Creates a graphics state initialized to the identity CTM.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ctm: Matrix2D::identity(),
        }
    }

    /// Concatenates `matrix` onto the CTM (`GraphicsState::add`).
    pub fn add(&mut self, matrix: Matrix2D) -> &mut Self {
        self.ctm = matrix.multiply(&self.ctm);
        self
    }

    /// Translates the CTM by `(shift_x, shift_y)` (`GraphicsState::translate`).
    pub fn translate(&mut self, shift_x: f64, shift_y: f64) -> &mut Self {
        self.add(Matrix2D::new(1.0, 0.0, 0.0, 1.0, shift_x, shift_y))
    }

    /// Rotates around `(x, y)` by `angle` degrees (`GraphicsState::rotate`).
    pub fn rotate(&mut self, x: f64, y: f64, angle_deg: f64) -> &mut Self {
        if angle_deg.abs() < 1e-5 {
            return self;
        }
        let rad = angle_deg.to_radians();
        let c = rad.cos();
        let s = rad.sin();
        self.add(Matrix2D::new(c, s, -s, c, x, y));
        self.translate(-x, -y)
    }

    /// Transforms a point into user space (`GraphicsState::toUserSpace`).
    #[must_use]
    pub fn to_user_space(&self, x: f64, y: f64) -> (f64, f64) {
        self.ctm.transform_point(x, y)
    }
}

/// Normalized external URI link annotation extracted from a PDF page (`Page::getExternalLinks`).
#[derive(Debug, Clone, PartialEq)]
pub struct ExternalLink {
    /// Link rectangle normalized to the imported page boundary and rotation.
    pub rect: Rectangle,
    /// Optional flattened quad points `(x1, y1, ...)` normalized to the imported page boundary.
    pub quad_points: Vec<f64>,
    /// Target URI bytes/string.
    pub uri: String,
    /// Additional flattened annotation dictionary entries (e.g. `Border`, `C`, `F`, `H`).
    pub extra_entries: PdfDictionary,
}

/// Represents a single page of a parsed PDF document (`setasign\Fpdi\PdfReader\Page`).
#[derive(Debug)]
pub struct Page<'a> {
    page_object: PdfIndirectObject,
    parser: &'a PdfParser,
    page_dict: RefCell<Option<PdfDictionary>>,
    inherited: RefCell<Option<PdfDictionary>>,
}

impl<'a> Page<'a> {
    pub(crate) fn new(page_object: PdfIndirectObject, parser: &'a PdfParser) -> Self {
        Self {
            page_object,
            parser,
            page_dict: RefCell::new(None),
            inherited: RefCell::new(None),
        }
    }

    /// Returns the indirect object for this page (`Page::getPageObject`).
    #[must_use]
    pub fn page_object(&self) -> &PdfIndirectObject {
        &self.page_object
    }

    /// Returns the resolved page dictionary (`Page::getPageDictionary`).
    pub fn page_dictionary(&self) -> Result<PdfDictionary> {
        if let Some(d) = self.page_dict.borrow().clone() {
            return Ok(d);
        }
        let resolved = self
            .parser
            .resolve(&PdfValue::IndirectObject(Box::new(self.page_object.clone())))?;
        let dict = match resolved {
            PdfValue::Dictionary(d) => d,
            _ => return Err(PdfError::Type("page object must be a dictionary".to_owned())),
        };
        *self.page_dict.borrow_mut() = Some(dict.clone());
        Ok(dict)
    }

    /// Reads a page attribute, optionally inheriting `Resources`, `MediaBox`, `CropBox`, and `Rotate`
    /// from ancestor `/Pages` nodes (`Page::getAttribute`).
    pub fn attribute(&self, name: &str, inherited: bool) -> Result<Option<PdfValue>> {
        let dict = self.page_dictionary()?;
        if let Some(val) = dict.get(name) {
            return Ok(Some(val.clone()));
        }

        const INHERITED_KEYS: [&str; 4] = ["Resources", "MediaBox", "CropBox", "Rotate"];
        if inherited && INHERITED_KEYS.contains(&name) {
            if self.inherited.borrow().is_none() {
                let mut missing: Vec<&str> = INHERITED_KEYS
                    .iter()
                    .copied()
                    .filter(|k| !dict.contains_key(k))
                    .collect();
                let mut found = PdfDictionary::new();
                if !missing.is_empty() {
                    let mut visited_parents: HashSet<u32> = HashSet::new();
                    visited_parents.insert(self.page_object.object_number);
                    let mut depth: usize = 0;
                    let mut current_parent = dict.get("Parent").cloned();

                    while let Some(parent_ref) = current_parent {
                        depth += 1;
                        if depth > self.parser.limits().max_page_tree_depth {
                            return Err(PdfError::LimitExceeded(format!(
                                "page /Parent chain exceeds maximum depth ({})",
                                self.parser.limits().max_page_tree_depth
                            )));
                        }
                        if let PdfValue::IndirectRef(r) = &parent_ref
                            && !visited_parents.insert(r.object_number)
                        {
                            return Err(PdfError::CycleDetected(format!(
                                "cyclic /Parent reference ({})",
                                r.object_number
                            )));
                        }
                        let resolved = self.parser.resolve(&parent_ref)?;
                        let PdfValue::Dictionary(parent_dict) = resolved else {
                            break;
                        };
                        missing.retain(|key| {
                            if let Some(val) = parent_dict.get(key) {
                                found.insert((*key).to_owned(), val.clone());
                                false
                            } else {
                                true
                            }
                        });
                        if missing.is_empty() {
                            break;
                        }
                        current_parent = parent_dict.get("Parent").cloned();
                    }
                }
                *self.inherited.borrow_mut() = Some(found);
            }
            if let Some(ref inh) = *self.inherited.borrow()
                && let Some(val) = inh.get(name)
            {
                return Ok(Some(val.clone()));
            }
        }

        Ok(None)
    }

    /// Returns the page rotation normalized to `0..360` degrees (`Page::getRotation`).
    pub fn rotation(&self) -> Result<i32> {
        let Some(rot_val) = self.attribute("Rotate", true)? else {
            return Ok(0);
        };
        let resolved = self.parser.resolve(&rot_val)?;
        let raw = resolved.as_i64()?;
        let mut rot = (raw % 360) as i32;
        if rot < 0 {
            rot += 360;
        }
        Ok(rot)
    }

    /// Returns a page boundary box, optionally falling back through `Art/Trim/Bleed -> Crop -> Media`
    /// (`Page::getBoundary`).
    pub fn boundary(&self, box_kind: PageBoundary, fallback: bool) -> Result<Option<Rectangle>> {
        if let Some(val) = self.attribute(box_kind.as_str(), true)? {
            return Ok(Some(Rectangle::from_pdf_array(&val, self.parser)?));
        }
        if !fallback {
            return Ok(None);
        }
        match box_kind {
            PageBoundary::BleedBox | PageBoundary::TrimBox | PageBoundary::ArtBox => {
                self.boundary(PageBoundary::CropBox, true)
            }
            PageBoundary::CropBox => self.boundary(PageBoundary::MediaBox, true),
            PageBoundary::MediaBox => Ok(None),
        }
    }

    /// Returns `(width, height)` in PDF points for `box_kind`, swapping dimensions for 90°/270°
    /// rotations (`Page::getWidthAndHeight`).
    pub fn width_and_height(&self, box_kind: PageBoundary, fallback: bool) -> Result<Option<(f64, f64)>> {
        let Some(rect) = self.boundary(box_kind, fallback)? else {
            return Ok(None);
        };
        let rotation = self.rotation()?;
        let interchange = (rotation / 90) % 2 != 0;
        if interchange {
            Ok(Some((rect.height(), rect.width())))
        } else {
            Ok(Some((rect.width(), rect.height())))
        }
    }

    /// Returns the unfiltered content stream bytes for this page (`Page::getContentStream`).
    pub fn content_stream(&self) -> Result<Vec<u8>> {
        let dict = self.page_dictionary()?;
        let Some(contents_raw) = dict.get("Contents") else {
            return Ok(Vec::new());
        };
        let contents = self.parser.resolve(contents_raw)?;
        match contents {
            PdfValue::Null => Ok(Vec::new()),
            PdfValue::Stream(stream) => match self.parser.unfilter_stream(&stream) {
                Ok(bytes) => Ok(bytes),
                Err(PdfError::LimitExceeded(msg)) => Err(PdfError::LimitExceeded(msg)),
                Err(PdfError::Filter(_) | PdfError::UnsupportedFilter(_)) => Ok(Vec::new()),
                Err(e) => Err(e),
            },
            PdfValue::Array(items) => {
                let mut parts: Vec<Vec<u8>> = Vec::with_capacity(items.len());
                let mut total_bytes: usize = 0;
                for item in items {
                    let resolved = self.parser.resolve(&item)?;
                    let PdfValue::Stream(stream) = resolved else {
                        continue;
                    };
                    match self.parser.unfilter_stream(&stream) {
                        Ok(bytes) => {
                            total_bytes = total_bytes.saturating_add(bytes.len()).saturating_add(1);
                            if total_bytes > self.parser.limits().max_decompressed_stream_bytes {
                                return Err(PdfError::LimitExceeded(format!(
                                    "combined page content streams exceed maximum ({} bytes)",
                                    self.parser.limits().max_decompressed_stream_bytes
                                )));
                            }
                            parts.push(bytes);
                        }
                        Err(PdfError::LimitExceeded(msg)) => {
                            return Err(PdfError::LimitExceeded(msg));
                        }
                        Err(PdfError::Filter(_) | PdfError::UnsupportedFilter(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
                let mut combined = Vec::with_capacity(total_bytes);
                for (idx, part) in parts.into_iter().enumerate() {
                    if idx > 0 {
                        combined.push(b'\n');
                    }
                    combined.extend_from_slice(&part);
                }
                Ok(combined)
            }
            _ => Err(PdfError::Reader(
                "page /Contents must be an array or stream".to_owned(),
            )),
        }
    }

    /// Extracts external URI link annotations normalized to `box_kind` and page rotation
    /// (`Page::getExternalLinks` in PHP).
    pub fn external_links(&self, box_kind: PageBoundary) -> Result<Vec<ExternalLink>> {
        let dict = self.page_dictionary()?;
        let Some(annots_raw) = dict.get("Annots") else {
            return Ok(Vec::new());
        };
        let Ok(PdfValue::Array(entries)) = self.parser.resolve(annots_raw) else {
            return Ok(Vec::new());
        };

        let Some(bbox) = self.boundary(box_kind, true)? else {
            return Ok(Vec::new());
        };
        let rotation = self.rotation()?;

        let mut links = Vec::new();
        for entry in entries {
            let Ok(PdfValue::Dictionary(mut annot)) = self.parser.resolve(&entry) else {
                continue;
            };

            let is_link = annot
                .get("Subtype")
                .and_then(|v| self.parser.resolve(v).ok())
                .is_some_and(|v| matches!(v, PdfValue::Name(n) if n == "Link"));
            if !is_link {
                continue;
            }

            if let Some(dest) = annot.get("Dest")
                && let Ok(resolved) = self.parser.resolve(dest)
                && !resolved.is_null()
            {
                continue;
            }

            let Some(action_raw) = annot.get("A") else {
                continue;
            };
            let Ok(PdfValue::Dictionary(action)) = self.parser.resolve(action_raw) else {
                continue;
            };
            let is_uri = action
                .get("S")
                .and_then(|v| self.parser.resolve(v).ok())
                .is_some_and(|v| matches!(v, PdfValue::Name(n) if n == "URI"));
            if !is_uri {
                continue;
            }

            let Some(uri_raw) = action.get("URI") else {
                continue;
            };
            let uri_bytes = match self.parser.resolve(uri_raw) {
                Ok(PdfValue::LiteralString(s)) => unescape_pdf_string(&s),
                Ok(PdfValue::HexString(h)) => {
                    match decode_ascii_hex(h.as_bytes(), self.parser.limits().max_input_bytes) {
                        Ok(b) => b,
                        Err(_) => continue,
                    }
                }
                _ => continue,
            };
            let uri = String::from_utf8_lossy(&uri_bytes).into_owned();

            let Some(rect_raw) = annot.get("Rect") else {
                continue;
            };
            let Ok(rect) = Rectangle::from_pdf_array(rect_raw, self.parser) else {
                continue;
            };
            if rect.width() == 0.0 || rect.height() == 0.0 {
                continue;
            }

            let mut gs = GraphicsState::new();
            gs.translate(-bbox.llx(), -bbox.lly());
            gs.rotate(bbox.llx(), bbox.lly(), -(rotation as f64));
            match rotation {
                90 => {
                    gs.translate(-bbox.width(), 0.0);
                }
                180 => {
                    gs.translate(-bbox.width(), -bbox.height());
                }
                270 => {
                    gs.translate(0.0, -bbox.height());
                }
                _ => {}
            }

            let (llx, lly) = gs.to_user_space(rect.llx(), rect.lly());
            let (urx, ury) = gs.to_user_space(rect.urx(), rect.ury());
            let normalized_rect = Rectangle::new(llx, lly, urx, ury);

            let mut normalized_quad_points = Vec::new();
            if let Some(qp_raw) = annot.get("QuadPoints")
                && let Ok(PdfValue::Array(qp_arr)) = self.parser.resolve(qp_raw)
                && qp_arr.len() % 8 == 0
            {
                let mut ok = true;
                let mut pts = Vec::with_capacity(qp_arr.len());
                for pair in qp_arr.as_chunks::<2>().0 {
                    let x = self.parser.resolve(&pair[0]).and_then(|v| v.as_f64());
                    let y = self.parser.resolve(&pair[1]).and_then(|v| v.as_f64());
                    match (x, y) {
                        (Ok(xv), Ok(yv)) => {
                            let (tx, ty) = gs.to_user_space(xv, yv);
                            pts.push(tx);
                            pts.push(ty);
                        }
                        _ => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    normalized_quad_points = pts;
                }
            }

            for drop_key in [
                "P",
                "NM",
                "AP",
                "AS",
                "Type",
                "Subtype",
                "Rect",
                "A",
                "QuadPoints",
                "Rotate",
                "M",
                "StructParent",
                "OC",
            ] {
                annot.remove(drop_key);
            }

            let flattened = match self.parser.flatten(&PdfValue::Dictionary(annot)) {
                Ok(PdfValue::Dictionary(d)) => d,
                _ => continue,
            };

            links.push(ExternalLink {
                rect: normalized_rect,
                quad_points: normalized_quad_points,
                uri,
                extra_entries: flattened,
            });
        }

        Ok(links)
    }
}

/// High-level PDF reader exposing PDF version, page count, and page objects (`PdfReader` in PHP).
#[derive(Debug)]
pub struct PdfReader {
    parser: PdfParser,
    page_count: RefCell<Option<usize>>,
    pages: RefCell<Vec<PdfIndirectObject>>,
}

impl PdfReader {
    /// Creates a `PdfReader` from a [`PdfParser`].
    #[must_use]
    pub fn new(parser: PdfParser) -> Self {
        Self {
            parser,
            page_count: RefCell::new(None),
            pages: RefCell::new(Vec::new()),
        }
    }

    /// Creates a `PdfReader` directly from raw PDF bytes with default security limits.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Ok(Self::new(PdfParser::from_bytes(bytes)?))
    }

    /// Returns a reference to the underlying [`PdfParser`] (`PdfReader::getParser`).
    #[must_use]
    pub fn parser(&self) -> &PdfParser {
        &self.parser
    }

    /// Returns the PDF version string, e.g. `"1.4"` (`PdfReader::getPdfVersion`).
    pub fn pdf_version(&self) -> Result<String> {
        let (maj, min) = self.parser.pdf_version()?;
        Ok(format!("{maj}.{min}"))
    }

    /// Returns the total page count declared in the document's `/Pages` tree (`PdfReader::getPageCount`).
    pub fn page_count(&self) -> Result<usize> {
        if let Some(count) = *self.page_count.borrow() {
            return Ok(count);
        }
        let catalog = self.parser.catalog()?;
        let pages_ref = catalog
            .get("Pages")
            .ok_or_else(|| PdfError::Reader("catalog missing /Pages entry".to_owned()))?;
        let pages = self.parser.resolve(pages_ref)?;
        let pages_dict = pages.as_dict()?;
        let count_val = pages_dict
            .get("Count")
            .ok_or_else(|| PdfError::Reader("/Pages dictionary missing /Count".to_owned()))?;
        let count_i64 = self.parser.resolve(count_val)?.as_i64()?;
        let count = usize::try_from(count_i64)
            .map_err(|_| PdfError::Reader(format!("invalid /Pages /Count: {count_i64}")))?;
        if count > self.parser.limits().max_pages {
            return Err(PdfError::LimitExceeded(format!(
                "page count ({count}) exceeds maximum ({})",
                self.parser.limits().max_pages
            )));
        }
        *self.page_count.borrow_mut() = Some(count);
        Ok(count)
    }

    /// Returns a 1-based [`Page`] (`PdfReader::getPage`).
    pub fn page(&self, page_number: usize) -> Result<Page<'_>> {
        let count = self.page_count()?;
        if page_number < 1 || page_number > count {
            return Err(PdfError::InvalidArgument(format!(
                "page number \"{page_number}\" out of available page range (1 - {count})"
            )));
        }
        self.read_all_pages()?;
        let pages = self.pages.borrow();
        let obj = pages
            .get(page_number - 1)
            .ok_or_else(|| PdfError::Reader(format!("page {page_number} not found in the page tree")))?;
        Ok(Page::new(obj.clone(), &self.parser))
    }

    fn read_all_pages(&self) -> Result<()> {
        if !self.pages.borrow().is_empty() {
            return Ok(());
        }
        let expected_count = self.page_count()?;
        let catalog = self.parser.catalog()?;
        let pages_ref = catalog
            .get("Pages")
            .ok_or_else(|| PdfError::Reader("catalog missing /Pages entry".to_owned()))?;

        let mut visited_nodes: HashSet<u32> = HashSet::new();
        if let PdfValue::IndirectRef(r) = pages_ref {
            visited_nodes.insert(r.object_number);
        }
        let pages_val = self.parser.resolve(pages_ref)?;
        let pages_dict = pages_val.as_dict()?;
        let kids_raw = pages_dict
            .get("Kids")
            .ok_or_else(|| PdfError::Reader("/Pages dictionary missing /Kids".to_owned()))?;
        let kids = self.parser.resolve(kids_raw)?;

        let mut collected = Vec::with_capacity(expected_count.min(1024));
        self.walk_kids(&kids, expected_count, &mut visited_nodes, &mut collected, 0)?;
        *self.pages.borrow_mut() = collected;
        Ok(())
    }

    fn walk_kids(
        &self,
        kids_val: &PdfValue,
        expected_count: usize,
        visited_nodes: &mut HashSet<u32>,
        collected: &mut Vec<PdfIndirectObject>,
        depth: usize,
    ) -> Result<()> {
        if depth > self.parser.limits().max_page_tree_depth {
            return Err(PdfError::LimitExceeded(format!(
                "page tree depth exceeds maximum ({})",
                self.parser.limits().max_page_tree_depth
            )));
        }
        let kids = kids_val.as_array()?;
        for entry in kids {
            if collected.len() >= expected_count {
                break;
            }
            let r = entry.as_indirect_ref()?;
            if !visited_nodes.insert(r.object_number) {
                return Err(PdfError::CycleDetected(
                    "recursive /Pages dictionary detected".to_owned(),
                ));
            }
            let obj = self.parser.get_indirect_object(r.object_number)?;
            let dict = match &obj.value {
                PdfValue::Dictionary(d) => d.clone(),
                other => {
                    let resolved = self.parser.resolve(other)?;
                    resolved.as_dict()?.clone()
                }
            };
            let is_pages = dict
                .get("Type")
                .and_then(|v| self.parser.resolve(v).ok())
                .is_some_and(|v| matches!(v, PdfValue::Name(n) if n == "Pages"));

            if is_pages {
                let child_kids_raw = dict
                    .get("Kids")
                    .ok_or_else(|| PdfError::Reader("/Pages node missing /Kids".to_owned()))?;
                let child_kids = self.parser.resolve(child_kids_raw)?;
                self.walk_kids(&child_kids, expected_count, visited_nodes, collected, depth + 1)?;
            } else {
                collected.push(obj);
            }
        }
        Ok(())
    }
}
