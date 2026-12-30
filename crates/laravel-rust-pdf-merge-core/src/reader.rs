//! High-level PDF reader, page tree traversal, boundaries, geometry, and link extraction.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfReader/*`, `src/GraphicsState.php`,
//! and `src/Math/*`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::error::{PdfError, Result};
use crate::limits::FREE_CHAIN_NODES;
use crate::parser::{PdfParser, Resolved};
use crate::types::{PdfArray, PdfDictionary, PdfIndirectObject, PdfValue, hex_nibble, unescape_pdf_string};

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
        Self::from_resolved(parser.resolve_node(value)?.value(), parser)
    }

    /// The same from a value that is already resolved.
    pub(crate) fn from_resolved(value: &PdfValue, parser: &PdfParser) -> Result<Self> {
        let arr = value.as_array()?;
        if arr.len() != 4 {
            return Err(PdfError::Type(format!(
                "rectangle array must have 4 elements, got {}",
                arr.len()
            )));
        }
        let mut coords = [0.0_f64; 4];
        for (slot, item) in coords.iter_mut().zip(arr) {
            *slot = parser.resolve_node(item)?.value().as_f64()?;
        }
        Ok(Self::new(coords[0], coords[1], coords[2], coords[3]))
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
        PdfValue::Array(
            vec![
                num_to_pdf_value(self.llx),
                num_to_pdf_value(self.lly),
                num_to_pdf_value(self.urx),
                num_to_pdf_value(self.ury),
            ]
            .into(),
        )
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
    /// The URI as the document holds it, a byte string: UTF-8 in most documents, UTF-16BE with a
    /// byte-order mark in others. FPDI writes these bytes unchanged, and so does the port.
    pub uri: Vec<u8>,
    /// Additional flattened annotation dictionary entries (e.g. `Border`, `C`, `F`, `H`).
    pub extra_entries: PdfDictionary,
}

/// Keys a page inherits from its `/Parent` nodes (`Page::$inheritedKeys` in PHP).
const INHERITED_KEYS: [&str; 4] = ["Resources", "MediaBox", "CropBox", "Rotate"];

/// A dictionary entry together with the indirect object that holds it.
pub(crate) type Entry = (Rc<PdfIndirectObject>, usize);

/// The value of an entry found by a page attribute lookup.
pub(crate) fn entry_value(entry: &Entry) -> Result<&PdfValue> {
    match &entry.0.value {
        PdfValue::Dictionary(dict) => Ok(dict.entry(entry.1).1),
        _ => Err(PdfError::Type("page object must be a dictionary".to_owned())),
    }
}

pub(crate) fn dictionary_of(object: &Rc<PdfIndirectObject>) -> Result<&PdfDictionary> {
    match &object.value {
        PdfValue::Dictionary(dict) => Ok(dict),
        _ => Err(PdfError::Type("dictionary value expected".to_owned())),
    }
}

/// Whether a page tree node's `/Type` is `Pages`. PHP compares the entry itself with `"Pages"`,
/// so an indirect `/Type` never matches.
fn is_pages_node(dict: &PdfDictionary) -> bool {
    matches!(dict.get("Type"), Some(PdfValue::Name(name)) if name == "Pages")
}

/// The object whose value a page's value resolves to (`PdfType::resolve($page->value, $parser)`
/// in `Page::getPageDictionary`).
fn resolved_page_object(parser: &PdfParser, object: Rc<PdfIndirectObject>) -> Result<Rc<PdfIndirectObject>> {
    match parser.follow(&object.value, &mut HashSet::new())? {
        Resolved::Object(target) => Ok(target),
        // The value is part of `object` itself: the innermost of the `N G obj` heads around it.
        Resolved::Borrowed(_) => Ok(innermost_object(object)),
    }
}

fn innermost_object(object: Rc<PdfIndirectObject>) -> Rc<PdfIndirectObject> {
    let mut current = object;
    while let PdfValue::IndirectObject(inner) = &current.value {
        current = Rc::new((**inner).clone());
    }
    current
}

/// A page as `PdfReader::readPages` stored it: a reference taken as it is, or an object it read.
#[derive(Debug, Clone)]
enum PageEntry {
    Reference(u32),
    Object(Rc<PdfIndirectObject>),
}

/// Represents a single page of a parsed PDF document (`setasign\Fpdi\PdfReader\Page`).
#[derive(Debug)]
pub struct Page<'a> {
    parser: &'a PdfParser,
    page_object: Rc<PdfIndirectObject>,
    /// The object whose value is the page dictionary: the page object, or the one its value
    /// leads to.
    dictionary_object: RefCell<Option<Rc<PdfIndirectObject>>>,
    /// Inherited entries by key, looked for once along `/Parent`.
    inherited: RefCell<Option<HashMap<&'static str, Entry>>>,
}

impl<'a> Page<'a> {
    pub(crate) fn new(page_object: Rc<PdfIndirectObject>, parser: &'a PdfParser) -> Self {
        Self {
            page_object,
            parser,
            dictionary_object: RefCell::new(None),
            inherited: RefCell::new(None),
        }
    }

    /// Returns the indirect object for this page (`Page::getPageObject`).
    #[must_use]
    pub fn page_object(&self) -> &PdfIndirectObject {
        &self.page_object
    }

    /// The object whose value is the page dictionary (`Page::getPageDictionary`).
    fn dictionary_object(&self) -> Result<Rc<PdfIndirectObject>> {
        if let Some(object) = self.dictionary_object.borrow().clone() {
            return Ok(object);
        }
        let object = resolved_page_object(self.parser, Rc::clone(&self.page_object))?;
        *self.dictionary_object.borrow_mut() = Some(Rc::clone(&object));
        Ok(object)
    }

    /// Returns the resolved page dictionary (`Page::getPageDictionary`).
    pub fn page_dictionary(&self) -> Result<PdfDictionary> {
        Ok(dictionary_of(&self.dictionary_object()?)?.clone())
    }

    /// Reads a page attribute, optionally inheriting `Resources`, `MediaBox`, `CropBox`, and `Rotate`
    /// from ancestor `/Pages` nodes (`Page::getAttribute`).
    pub fn attribute(&self, name: &str, inherited: bool) -> Result<Option<PdfValue>> {
        self.attribute_entry(name, inherited)?
            .map(|entry| entry_value(&entry).cloned())
            .transpose()
    }

    /// An entry of the page dictionary itself, without inheritance.
    pub(crate) fn own_entry(&self, name: &str) -> Result<Option<Entry>> {
        let object = self.dictionary_object()?;
        let index = dictionary_of(&object)?.position(name);
        Ok(index.map(|index| (Rc::clone(&object), index)))
    }

    /// [`Self::attribute`] without copying the value.
    fn attribute_entry(&self, name: &str, inherited: bool) -> Result<Option<Entry>> {
        let object = self.dictionary_object()?;
        if let Some(index) = dictionary_of(&object)?.position(name) {
            return Ok(Some((Rc::clone(&object), index)));
        }
        if !inherited {
            return Ok(None);
        }
        let Some(key) = INHERITED_KEYS.iter().copied().find(|key| *key == name) else {
            return Ok(None);
        };
        if self.inherited.borrow().is_none() {
            // PHP looks for the inherited keys once. When that fails, a later lookup finds
            // none of them either.
            let mut found = HashMap::new();
            let result = self.collect_inherited(&object, &mut found);
            *self.inherited.borrow_mut() = Some(found);
            result?;
        }
        Ok(self
            .inherited
            .borrow()
            .as_ref()
            .and_then(|found| found.get(key).cloned()))
    }

    /// Walks `/Parent` for the keys the page dictionary lacks (`Page::getAttribute` in PHP).
    fn collect_inherited(
        &self,
        page: &Rc<PdfIndirectObject>,
        found: &mut HashMap<&'static str, Entry>,
    ) -> Result<()> {
        let mut missing: Vec<&'static str> = INHERITED_KEYS.to_vec();
        // Every object met on the way is remembered, as PHP remembers it, so that a cycle is an error.
        let mut visited: HashSet<u32> = HashSet::from([page.object_number]);
        // The object whose dictionary is looked at.
        let mut current = Rc::clone(page);
        let mut nodes = 0u64;
        // A parent that is no dictionary ends the walk.
        while let Ok(dict) = dictionary_of(&current) {
            for key in &missing {
                if let Some(index) = dict.position(key) {
                    found.insert(key, (Rc::clone(&current), index));
                }
            }
            missing.retain(|key| !found.contains_key(key));
            let Some(reference) = dict.get("Parent") else {
                break;
            };
            if missing.is_empty() {
                break;
            }
            match self.parser.follow(reference, &mut visited)? {
                Resolved::Object(object) => current = object,
                // A parent written inline is taken as a node of its own.
                Resolved::Borrowed(PdfValue::Dictionary(inline)) => {
                    current = Rc::new(PdfIndirectObject::new(0, 0, PdfValue::Dictionary(inline.clone())));
                }
                Resolved::Borrowed(_) => break,
            }
            nodes += 1;
            if nodes > FREE_CHAIN_NODES {
                self.parser.charge_chain_step()?;
            }
        }
        Ok(())
    }

    /// Returns the page rotation normalized to `0..360` degrees (`Page::getRotation`).
    pub fn rotation(&self) -> Result<i32> {
        let Some(entry) = self.attribute_entry("Rotate", true)? else {
            return Ok(0);
        };
        let resolved = self.parser.resolve_node(entry_value(&entry)?)?;
        // PHP's `%` casts both operands to integer.
        let raw = resolved.value().as_i64()?;
        let mut rot = (raw % 360) as i32;
        if rot < 0 {
            rot += 360;
        }
        Ok(rot)
    }

    /// Returns a page boundary box, optionally falling back through `Art/Trim/Bleed -> Crop -> Media`
    /// (`Page::getBoundary`).
    pub fn boundary(&self, box_kind: PageBoundary, fallback: bool) -> Result<Option<Rectangle>> {
        if let Some(entry) = self.attribute_entry(box_kind.as_str(), true)? {
            let value = self.parser.resolve_node(entry_value(&entry)?)?;
            return Ok(Some(Rectangle::from_resolved(value.value(), self.parser)?));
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
        let object = self.dictionary_object()?;
        let dict = dictionary_of(&object)?;
        let Some(contents_raw) = dict.get("Contents") else {
            return Ok(Vec::new());
        };
        let contents = self.parser.resolve_node(contents_raw)?;
        match contents.value() {
            PdfValue::Null => Ok(Vec::new()),
            PdfValue::Stream(stream) => match self.parser.page_content(&contents, stream) {
                Ok(bytes) => Ok(bytes),
                Err(PdfError::LimitExceeded(msg)) => Err(PdfError::LimitExceeded(msg)),
                Err(PdfError::Filter(_) | PdfError::UnsupportedFilter(_)) => Ok(Vec::new()),
                Err(e) => Err(e),
            },
            PdfValue::Array(items) => {
                let mut parts: Vec<Vec<u8>> = Vec::with_capacity(items.len());
                let mut total_bytes: usize = 0;
                for item in items.iter() {
                    // A reference takes at least four bytes in the document.
                    self.parser.charge_covered(4)?;
                    let resolved = self.parser.resolve_node(item)?;
                    let PdfValue::Stream(stream) = resolved.value() else {
                        continue;
                    };
                    match self.parser.page_content(&resolved, stream) {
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
                "array or stream expected for /Contents".to_owned(),
            )),
        }
    }

    /// Extracts external URI link annotations normalized to `box_kind` and page rotation
    /// (`Page::getExternalLinks` in PHP). A link that cannot be read is left out, as in PHP;
    /// a limit that was passed is the error.
    pub fn external_links(&self, box_kind: PageBoundary) -> Result<Vec<ExternalLink>> {
        let object = self.dictionary_object()?;
        let entries = match dictionary_of(&object)?.get("Annots") {
            Some(annots) => match self.parser.resolve_node(annots) {
                Ok(resolved) => match resolved.value() {
                    PdfValue::Array(entries) => entries.clone(),
                    _ => return Ok(Vec::new()),
                },
                Err(error) => return self.parser.passed_over(error, Vec::new()),
            },
            None => return Ok(Vec::new()),
        };

        let mut links = Vec::new();
        for entry in entries.iter() {
            // A reference takes at least four bytes in the document.
            self.parser.charge_covered(4)?;
            if let Some(link) = self.external_link(entry, box_kind) {
                links.push(link);
            }
            // A link that cannot be read is left out; a limit ends the reading at once.
            self.parser.take_passed_limit()?;
        }
        Ok(links)
    }

    /// One link annotation, or `None` when it is no URI link or cannot be read.
    fn external_link(&self, entry: &PdfValue, box_kind: PageBoundary) -> Option<ExternalLink> {
        let parser = self.parser;
        let annotation = keep_limit(parser, parser.resolve_node(entry))?;
        let PdfValue::Dictionary(annot) = annotation.value() else {
            return None;
        };
        let is_name = |value: Option<&PdfValue>, expected: &str| {
            value.is_some_and(|value| {
                resolve_opt(parser, value).is_some_and(
                    |resolved| matches!(resolved.value(), PdfValue::Name(name) if name == expected),
                )
            })
        };

        if !is_name(annot.get("Subtype"), "Link") {
            return None;
        }
        // A link with a destination is an internal link.
        if annot
            .get("Dest")
            .is_some_and(|dest| resolve_opt(parser, dest).is_none_or(|resolved| !resolved.value().is_null()))
        {
            return None;
        }
        let action = resolve_opt(parser, annot.get("A")?)?;
        let PdfValue::Dictionary(action) = action.value() else {
            return None;
        };
        if !is_name(action.get("S"), "URI") {
            return None;
        }

        let uri_value = resolve_opt(parser, action.get("URI")?)?;
        let uri_bytes = match uri_value.value() {
            PdfValue::LiteralString(raw) => unescape_pdf_string(raw),
            // The address is gone over as it stands, before half of its bytes are dropped.
            PdfValue::HexString(hex) => {
                keep_limit(parser, parser.charge_covered(hex.len()))?;
                php_hex2bin(hex)?
            }
            _ => return None,
        };
        // The links hold their URI for the output, as they hold the bytes of the page.
        keep_limit(parser, parser.charge_link_bytes(uri_bytes.len()))?;
        let uri = uri_bytes;

        let rect_value = resolve_opt(parser, annot.get("Rect")?)?;
        let rect_value = rect_value.value();
        if rect_value.as_array().map_or(true, |arr| arr.len() != 4) {
            return None;
        }
        let rect = keep_limit(parser, Rectangle::from_resolved(rect_value, parser))?;
        if rect.width() == 0.0 || rect.height() == 0.0 {
            return None;
        }

        let bbox = keep_limit(parser, self.boundary(box_kind, true))??;
        let rotation = keep_limit(parser, self.rotation())?;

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

        // Quad points come in groups of eight. Any other number leaves the link without them;
        // a value that is not a number, or a /QuadPoints that cannot be read, drops the link.
        let mut normalized_quad_points = Vec::new();
        if let Some(quad_points) = annot.get("QuadPoints") {
            let quad_points = resolve_opt(parser, quad_points)?;
            if let PdfValue::Array(qp_arr) = quad_points.value()
                && qp_arr.len().is_multiple_of(8)
            {
                for pair in qp_arr.as_chunks::<2>().0 {
                    let x = resolve_opt(parser, &pair[0])?.value().as_f64().ok()?;
                    let y = resolve_opt(parser, &pair[1])?.value().as_f64().ok()?;
                    let (tx, ty) = gs.to_user_space(x, y);
                    keep_limit(parser, parser.charge_link_value())?;
                    keep_limit(parser, parser.charge_link_value())?;
                    normalized_quad_points.push(tx);
                    normalized_quad_points.push(ty);
                }
            }
        }

        // The entries FPDI does not carry over are removed, then the rest is flattened. The
        // dictionary is gone over for that, entry by entry.
        keep_limit(
            parser,
            parser.charge_covered(annot.iter().count().saturating_mul(4)),
        )?;
        let mut extra = (*annot).clone();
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
            extra.remove(drop_key);
        }
        let flattened = match keep_limit(parser, parser.flatten(&PdfValue::Dictionary(extra)))? {
            PdfValue::Dictionary(d) => d,
            _ => return None,
        };
        // The links hold their strings for the output too.
        keep_limit(parser, parser.charge_link_bytes(string_bytes_in(&flattened)))?;

        Some(ExternalLink {
            rect: normalized_rect,
            quad_points: normalized_quad_points,
            uri,
            extra_entries: flattened,
        })
    }
}

/// A reference or embedded object resolved, `None` when it cannot be.
fn resolve_opt<'a>(parser: &PdfParser, value: &'a PdfValue) -> Option<Resolved<'a>> {
    keep_limit(parser, parser.resolve_node(value))
}

/// What a read gave, `None` when it failed and the failure only leaves a link out. A limit that
/// was passed is kept for the next answer that can be an error.
fn keep_limit<T>(parser: &PdfParser, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            parser.pass_over(error);
            None
        }
    }
}

/// The bytes of strings a dictionary holds, literal and hexadecimal ones, at any depth.
fn string_bytes_in(dict: &PdfDictionary) -> usize {
    dict.iter().map(|(_, value)| string_bytes_of(value)).sum()
}

fn string_bytes_of(value: &PdfValue) -> usize {
    match value {
        PdfValue::LiteralString(bytes) => bytes.len(),
        PdfValue::HexString(hex) => hex.len(),
        PdfValue::Array(items) => items.iter().map(string_bytes_of).sum(),
        PdfValue::Dictionary(dict) => string_bytes_in(dict),
        PdfValue::IndirectObject(object) => string_bytes_of(&object.value),
        _ => 0,
    }
}

/// PHP's `hex2bin()`: an even number of hexadecimal digits, nothing else.
fn php_hex2bin(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?);
    }
    Some(out)
}

/// The kids of a page tree node and whether PHP treats the node as a leaf: with the leaf
/// shortcut on, a node whose `/Count` is an integer equal to the number of its kids.
fn node_kids(parser: &PdfParser, dict: &PdfDictionary, leaf_shortcut: bool) -> Result<(PdfArray, bool)> {
    let array_expected = || PdfError::Type("array value expected".to_owned());
    let kids = match dict.get("Kids") {
        Some(kids) => parser.resolve_node(kids)?,
        None => return Err(array_expected()),
    };
    let PdfValue::Array(items) = kids.value() else {
        return Err(array_expected());
    };
    let count = dict
        .get("Count")
        .map(|count| parser.resolve_node(count))
        .transpose()?;
    let is_leaf = leaf_shortcut
        && count.as_ref().is_some_and(
            |count| matches!(count.value(), PdfValue::Integer(n) if usize::try_from(*n) == Ok(items.len())),
        );
    Ok((items.clone(), is_leaf))
}

/// High-level PDF reader exposing PDF version, page count, and page objects (`PdfReader` in PHP).
#[derive(Debug)]
pub struct PdfReader {
    parser: PdfParser,
    page_count: RefCell<Option<usize>>,
    pages: RefCell<Option<Vec<PageEntry>>>,
}

impl PdfReader {
    /// Creates a `PdfReader` from a [`PdfParser`].
    #[must_use]
    pub fn new(parser: PdfParser) -> Self {
        Self {
            parser,
            page_count: RefCell::new(None),
            pages: RefCell::new(None),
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

    /// The `/Pages` dictionary the catalog names, and the number of the object holding it.
    fn pages_dict(&self) -> Result<(Option<u32>, PdfDictionary)> {
        let catalog = self.parser.catalog()?;
        let pages_ref = catalog
            .get("Pages")
            .ok_or_else(|| PdfError::Type("dictionary value expected".to_owned()))?;
        match self.parser.resolve_node(pages_ref)? {
            Resolved::Object(object) => {
                let dict = dictionary_of(&object)?.clone();
                Ok((Some(object.object_number), dict))
            }
            // A catalog with the page tree written inline has no object of its own.
            Resolved::Borrowed(resolved) => match resolved {
                PdfValue::Dictionary(dict) => Ok((None, dict.clone())),
                _ => Err(PdfError::Type("dictionary value expected".to_owned())),
            },
        }
    }

    /// Returns the page count the document's `/Pages` dictionary declares (`PdfReader::getPageCount`).
    ///
    /// FPDI returns the `/Count` value as it is, an integer or a real, and only compares page
    /// numbers with it. A real counts as its whole part; one too large for that, or not finite,
    /// leaves every page of the tree reachable, which is what [`usize::MAX`] stands for here.
    pub fn page_count(&self) -> Result<usize> {
        if let Some(count) = *self.page_count.borrow() {
            return Ok(count);
        }
        let (_, pages_dict) = self.pages_dict()?;
        let count = pages_dict
            .get("Count")
            .ok_or_else(|| PdfError::Type("numeric value expected".to_owned()))?;
        let count = match self.parser.resolve_node(count)?.value() {
            PdfValue::Integer(n) => usize::try_from(*n).unwrap_or(0),
            PdfValue::Real(v) => {
                let whole = v.trunc();
                if whole < 1.0 {
                    0
                } else if whole >= usize::MAX as f64 {
                    usize::MAX
                } else {
                    whole as usize
                }
            }
            _ => return Err(PdfError::Type("numeric value expected".to_owned())),
        };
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
        let object = {
            let pages = self.pages.borrow();
            match pages.as_ref().and_then(|pages| pages.get(page_number - 1)) {
                Some(PageEntry::Reference(number)) => self.parser.object_rc(*number)?,
                Some(PageEntry::Object(object)) => Rc::clone(object),
                None => {
                    return Err(PdfError::Reader(format!(
                        "page {page_number} not found in the page tree"
                    )));
                }
            }
        };
        let object = self.page_below(object, page_number)?;
        Ok(Page::new(object, &self.parser))
    }

    /// A page list entry may name a `/Pages` node: PHP then takes the first page below it, and
    /// when a node on the way has no kids, it reads every page object in the tree instead
    /// (`PdfReader::getPage`).
    fn page_below(&self, entry: Rc<PdfIndirectObject>, page_number: usize) -> Result<Rc<PdfIndirectObject>> {
        let page = resolved_page_object(&self.parser, Rc::clone(&entry))?;
        let dict = dictionary_of(&page)?;
        if !is_pages_node(dict) {
            return Ok(entry);
        }

        // The kids of this node are resolved; those of the nodes below are not, so a node with
        // an indirect /Kids is an error.
        let mut kids = node_kids(&self.parser, dict, false)?.0;
        let mut visited: HashSet<u32> = HashSet::from([page.object_number]);
        let mut nodes = 0u64;
        loop {
            // A node without kids makes PHP read every page object in the tree.
            let Some(first) = kids.first() else {
                return self.first_page_of_every_node(page_number);
            };
            let number = first.as_indirect_ref()?.object_number;
            if !visited.insert(number) {
                return Err(PdfError::CycleDetected(
                    "recursive pages dictionary detected".to_owned(),
                ));
            }
            let object = self.parser.object_rc(number)?;
            let dict = dictionary_of(&object)?;
            nodes += 1;
            if nodes > FREE_CHAIN_NODES {
                self.parser.charge_chain_step()?;
            }
            if !is_pages_node(dict) {
                return Ok(object);
            }
            kids = match dict.get("Kids") {
                Some(PdfValue::Array(items)) => items.clone(),
                _ => return Err(PdfError::Type("array value expected".to_owned())),
            };
        }
    }

    /// PHP's way out of a `/Pages` node without kids: the page of that number, once every page
    /// object in the tree has been read (`PdfReaderException::KIDS_EMPTY`).
    fn first_page_of_every_node(&self, page_number: usize) -> Result<Rc<PdfIndirectObject>> {
        let pages = self.all_pages_exhaustive()?;
        let object = match pages.get(page_number - 1) {
            Some(PageEntry::Object(object)) => Some(Rc::clone(object)),
            _ => None,
        };
        *self.pages.borrow_mut() = Some(pages);
        object.ok_or_else(|| PdfError::Reader(format!("page {page_number} not found in the page tree")))
    }

    /// The entries of the page list (`PdfReader::readPages` in PHP).
    fn read_all_pages(&self) -> Result<()> {
        if self.pages.borrow().is_some() {
            return Ok(());
        }
        let (root, pages_dict) = self.pages_dict()?;
        let mut visited: HashSet<u32> = root.into_iter().collect();
        let mut collected: Vec<PageEntry> = Vec::new();
        self.walk_kids(&pages_dict, true, &mut visited, &mut collected)?;
        *self.pages.borrow_mut() = Some(collected);
        Ok(())
    }

    /// Every page object below the root, whatever its nodes declare (PHP's `readPages(true)`).
    fn all_pages_exhaustive(&self) -> Result<Vec<PageEntry>> {
        let (root, pages_dict) = self.pages_dict()?;
        let mut visited: HashSet<u32> = root.into_iter().collect();
        let mut collected: Vec<PageEntry> = Vec::new();
        self.walk_kids(&pages_dict, false, &mut visited, &mut collected)?;
        Ok(collected)
    }

    /// Walks the page tree from `root` without nesting a call per level.
    ///
    /// With the leaf shortcut, a node whose `/Count` equals its number of kids is a leaf and its
    /// entries are taken as they are, read when a page is asked for. Every other node has each
    /// entry read, so that a cycle is caught.
    fn walk_kids(
        &self,
        root: &PdfDictionary,
        leaf_shortcut: bool,
        visited: &mut HashSet<u32>,
        collected: &mut Vec<PageEntry>,
    ) -> Result<()> {
        let max_pages = self.parser.limits().max_pages;
        let too_many = || {
            PdfError::LimitExceeded(format!(
                "page tree holds more pages than the maximum ({max_pages})"
            ))
        };
        let expected = self.page_count()?;
        // The nodes being walked, outermost first: their kids and the next one to visit.
        let (kids, is_leaf) = node_kids(&self.parser, root, leaf_shortcut)?;
        let mut stack: Vec<(PdfArray, bool, usize)> = vec![(kids, is_leaf, 0)];
        let mut nodes = 0u64;
        while let Some((kids, is_leaf, next)) = stack.last_mut() {
            // A node whose kids are all visited is done.
            let Some(reference) = kids.get(*next).cloned() else {
                stack.pop();
                continue;
            };
            *next += 1;
            let is_leaf = *is_leaf;
            let number = reference.as_indirect_ref()?.object_number;
            if is_leaf {
                if collected.len() >= max_pages {
                    return Err(too_many());
                }
                collected.push(PageEntry::Reference(number));
                continue;
            }
            if !visited.insert(number) {
                return Err(PdfError::CycleDetected(
                    "recursive pages dictionary detected".to_owned(),
                ));
            }
            let object = self.parser.object_rc(number)?;
            let PdfValue::Dictionary(dict) = &object.value else {
                // PHP asks for the object's /Type, which takes a dictionary.
                return Err(PdfError::Type("dictionary value expected".to_owned()));
            };
            nodes += 1;
            if nodes > FREE_CHAIN_NODES {
                self.parser.charge_chain_step()?;
            }
            if is_pages_node(dict) {
                let (kids, is_leaf) = node_kids(&self.parser, dict, leaf_shortcut)?;
                stack.push((kids, is_leaf, 0));
            } else {
                if collected.len() >= max_pages {
                    return Err(too_many());
                }
                collected.push(PageEntry::Object(object));
            }
            // PHP stops reading a node's kids once it has the declared number of pages. A count
            // that is no integer, or lies outside what a page list can hold, never matches.
            if collected.len() == expected {
                stack.pop();
            }
        }
        Ok(())
    }
}
