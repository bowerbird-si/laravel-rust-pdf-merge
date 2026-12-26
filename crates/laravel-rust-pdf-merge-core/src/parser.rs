//! Core PDF parser with indirect object resolution, object streams, and security bounds.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/PdfParser.php`.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::error::{PdfError, Result};
use crate::filters::decode_stream_filters_counted;
use crate::limits::ParserLimits;
use crate::tokenizer::{SliceTokenizer, StreamScanMemo, find_subslice};
use crate::types::{PdfDictionary, PdfIndirectObject, PdfStream, PdfValue, unescape_pdf_name};
use crate::xref::{CrossReference, XrefEntry};

/// Bytes searched for the `%PDF-` header: FPDI reads the document 100 bytes at a time, at most
/// 1000 times, before it gives up.
const HEADER_SCAN_BYTES: usize = 100_100;

/// Decoded contents of a PDF 1.5+ `/Type /ObjStm` compressed object stream.
#[derive(Debug)]
struct DecodedObjectStream {
    first: usize,
    data: Vec<u8>,
    /// Index of `(object_number, relative_offset_from_first)` entries in order.
    index: Vec<(u32, usize)>,
}

/// A value reached by following indirect references: either borrowed from the value the caller
/// passed, or kept alive by the indirect object that holds it.
#[derive(Debug, Clone)]
pub(crate) enum Resolved<'a> {
    /// A value inside the caller's value.
    Borrowed(&'a PdfValue),
    /// The indirect object whose value is the result.
    Object(Rc<PdfIndirectObject>),
}

impl<'a> Resolved<'a> {
    /// The object that holds the result, when it is not part of the value the caller passed.
    pub(crate) fn into_object(self) -> Option<Rc<PdfIndirectObject>> {
        match self {
            Self::Object(object) => Some(object),
            Self::Borrowed(_) => None,
        }
    }

    /// The resolved value, with embedded `N G obj` wrappers taken off as `PdfType::resolve` does.
    pub(crate) fn value(&self) -> &PdfValue {
        let mut value = match self {
            Self::Borrowed(v) => v,
            Self::Object(object) => &object.value,
        };
        while let PdfValue::IndirectObject(inner) = value {
            value = &inner.value;
        }
        value
    }
}

/// PDF parser for reading cross-references, catalog, indirect objects, and streams (`PdfParser` in PHP).
#[derive(Debug)]
pub struct PdfParser {
    data: Vec<u8>,
    limits: ParserLimits,
    file_header: RefCell<Option<(usize, String)>>,
    xref: RefCell<Option<CrossReference>>,
    objects_cache: RefCell<HashMap<u32, Rc<PdfIndirectObject>>>,
    obj_streams_cache: RefCell<HashMap<u32, Rc<DecodedObjectStream>>>,
    objects_parsed_count: Cell<usize>,
    /// Bytes produced by decoding streams so far.
    decoded_bytes: Cell<u64>,
    stream_scans: StreamScanMemo,
}

impl PdfParser {
    /// Creates a new `PdfParser` from raw PDF bytes with default [`ParserLimits`].
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        Self::from_bytes_with_limits(bytes, ParserLimits::default())
    }

    /// Creates a new `PdfParser` from raw PDF bytes with custom [`ParserLimits`].
    pub fn from_bytes_with_limits(bytes: Vec<u8>, limits: ParserLimits) -> Result<Self> {
        if bytes.len() > limits.max_input_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "input PDF size ({} bytes) exceeds limit ({} bytes)",
                bytes.len(),
                limits.max_input_bytes
            )));
        }
        Ok(Self {
            data: bytes,
            limits,
            file_header: RefCell::new(None),
            xref: RefCell::new(None),
            objects_cache: RefCell::new(HashMap::new()),
            obj_streams_cache: RefCell::new(HashMap::new()),
            objects_parsed_count: Cell::new(0),
            decoded_bytes: Cell::new(0),
            stream_scans: StreamScanMemo::default(),
        })
    }

    /// Returns the configured [`ParserLimits`].
    #[must_use]
    pub fn limits(&self) -> &ParserLimits {
        &self.limits
    }

    /// Returns the raw input PDF bytes.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Decodes a stream's bytes with its filters, charging what they produce to the document's total.
    pub(crate) fn decode_stream(&self, stream: &PdfStream) -> Result<Vec<u8>> {
        let mut decoded_bytes = self.decoded_bytes.get();
        let result =
            decode_stream_filters_counted(&stream.data, &stream.dict, &self.limits, &mut decoded_bytes);
        self.decoded_bytes.set(decoded_bytes);
        result
    }

    /// Resolves and returns `(file_header_offset, header_line)` (`PdfParser::resolveFileHeader`).
    fn resolve_file_header(&self) -> Result<(usize, String)> {
        if let Some(cached) = self.file_header.borrow().clone() {
            return Ok(cached);
        }

        let scan_end = self.data.len().min(HEADER_SCAN_BYTES);
        let offset = find_subslice(&self.data[..scan_end], b"%PDF-")
            .ok_or_else(|| PdfError::Parser("unable to find PDF file header".to_owned()))?;

        let mut tok = SliceTokenizer::new(&self.data, offset, &self.stream_scans);
        let line = tok
            .read_line()
            .map(|b| String::from_utf8_lossy(b).trim().to_owned())
            .unwrap_or_default();

        *self.file_header.borrow_mut() = Some((offset, line.clone()));
        Ok((offset, line))
    }

    /// Returns the parsed [`CrossReference`] (`PdfParser::getCrossReference` in PHP).
    pub fn cross_reference(&self) -> Result<CrossReference> {
        if let Some(xref) = self.xref.borrow().clone() {
            return Ok(xref);
        }
        let (header_offset, _) = self.resolve_file_header()?;
        let mut decoded_bytes = self.decoded_bytes.get();
        let parsed = CrossReference::parse(
            &self.data,
            header_offset,
            &self.limits,
            &self.stream_scans,
            &mut decoded_bytes,
        );
        self.decoded_bytes.set(decoded_bytes);
        let parsed = parsed?;
        *self.xref.borrow_mut() = Some(parsed.clone());
        Ok(parsed)
    }

    /// Returns the PDF version as `(major, minor)` (`PdfParser::getPdfVersion`).
    ///
    /// Honors the `/Version` entry in the document catalog if present.
    pub fn pdf_version(&self) -> Result<(u8, u8)> {
        let (_, header) = self.resolve_file_header()?;
        let (mut major, mut minor) = header_version(&header)
            .ok_or_else(|| PdfError::Parser("unable to extract PDF version from file header".to_owned()))?;

        // PHP turns whatever /Version holds into text and splits it on ".".
        if let Some(ver_val) = self.catalog()?.get("Version")
            && let version = match self.resolve_node(ver_val)?.value() {
                PdfValue::Name(name) => unescape_pdf_name(name),
                PdfValue::LiteralString(raw) => String::from_utf8_lossy(raw).into_owned(),
                PdfValue::Integer(n) => n.to_string(),
                PdfValue::Real(v) => v.to_string(),
                PdfValue::Boolean(b) => u8::from(*b).to_string(),
                _ => String::new(),
            }
        {
            let parts: Vec<&str> = version.split('.').collect();
            if parts.len() == 2 {
                major = php_int_prefix(parts[0]).clamp(0, i64::from(u8::MAX)) as u8;
                minor = php_int_prefix(parts[1]).clamp(0, i64::from(u8::MAX)) as u8;
            }
        }

        Ok((major, minor))
    }

    /// Returns the document catalog dictionary (`PdfParser::getCatalog` in PHP).
    pub fn catalog(&self) -> Result<PdfDictionary> {
        let xref = self.cross_reference()?;
        let root_val = xref
            .trailer()
            .get("Root")
            .ok_or_else(|| PdfError::CrossReference("missing /Root in trailer".to_owned()))?;
        let resolved = self.resolve_node(root_val)?;
        match resolved.value() {
            PdfValue::Dictionary(d) => Ok(d.clone()),
            _ => Err(PdfError::Type("catalog /Root must be a dictionary".to_owned())),
        }
    }

    /// Retrieves an indirect object by object number (`PdfParser::getIndirectObject` in PHP).
    pub fn get_indirect_object(&self, object_number: u32) -> Result<PdfIndirectObject> {
        self.object_rc(object_number).map(|object| (*object).clone())
    }

    /// The indirect object, shared with the parser's cache so that reading it again copies nothing.
    pub(crate) fn object_rc(&self, object_number: u32) -> Result<Rc<PdfIndirectObject>> {
        if let Some(cached) = self.objects_cache.borrow().get(&object_number) {
            return Ok(Rc::clone(cached));
        }
        self.get_indirect_object_guarded(object_number, &mut HashSet::new(), 0)
    }

    fn get_indirect_object_guarded(
        &self,
        object_number: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Rc<PdfIndirectObject>> {
        if let Some(cached) = self.objects_cache.borrow().get(&object_number) {
            return Ok(Rc::clone(cached));
        }

        if depth > self.limits.max_indirect_ref_depth {
            return Err(PdfError::LimitExceeded(format!(
                "indirect object lookup depth exceeds maximum ({})",
                self.limits.max_indirect_ref_depth
            )));
        }
        if !active_objects.insert(object_number) {
            return Err(PdfError::CycleDetected(format!(
                "indirect object recursion detected ({object_number})"
            )));
        }

        let result = self.load_indirect_object_inner(object_number, active_objects, depth);
        active_objects.remove(&object_number);

        if let Ok(object) = &result {
            let count = self.objects_parsed_count.get().saturating_add(1);
            self.objects_parsed_count.set(count);
            if count > self.limits.max_object_count {
                return Err(PdfError::LimitExceeded(format!(
                    "parsed indirect object count exceeds maximum ({})",
                    self.limits.max_object_count
                )));
            }
            self.objects_cache
                .borrow_mut()
                .insert(object_number, Rc::clone(object));
        }
        result
    }

    fn load_indirect_object_inner(
        &self,
        object_number: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Rc<PdfIndirectObject>> {
        let xref = self.cross_reference()?;
        let entry = xref
            .get_entry(object_number)
            .ok_or_else(|| PdfError::CrossReference(format!("object (id:{object_number}) not found")))?;

        match entry {
            XrefEntry::Uncompressed { offset, .. } => {
                let abs_offset = offset.saturating_add(xref.effective_header_offset);
                if abs_offset >= self.data.len() {
                    return Err(PdfError::CrossReference(format!(
                        "object (id:{object_number}) offset {abs_offset} out of bounds"
                    )));
                }
                let mut tok = SliceTokenizer::new(&self.data, abs_offset, &self.stream_scans);
                let mut vc = 0;
                let val = tok
                    .read_value(&self.limits, 0, &mut vc, &mut |dict| {
                        self.resolve_stream_length(dict, active_objects, depth + 1)
                    })?
                    .ok_or_else(|| {
                        PdfError::CrossReference(format!(
                            "object (id:{object_number}) not found at offset {offset}"
                        ))
                    })?;

                match val {
                    PdfValue::IndirectObject(obj) => {
                        if obj.object_number != object_number {
                            return Err(PdfError::CrossReference(format!(
                                "wrong object found, got {} while {object_number} was expected",
                                obj.object_number
                            )));
                        }
                        Ok(Rc::new(*obj))
                    }
                    _ => Err(PdfError::CrossReference(format!(
                        "object (id:{object_number}) not found at offset {offset}"
                    ))),
                }
            }
            XrefEntry::Compressed { object_stream, index } => {
                self.read_from_object_stream(object_number, object_stream, index, active_objects, depth)
            }
        }
    }

    fn resolve_stream_length(
        &self,
        dict: &PdfDictionary,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Option<usize>> {
        let Some(len_val) = dict.get("Length") else {
            return Ok(None);
        };
        match len_val {
            PdfValue::IndirectRef(r) => {
                let object = self.get_indirect_object_guarded(r.object_number, active_objects, depth)?;
                match object.value.as_i64() {
                    Ok(n) if n >= 0 => Ok(usize::try_from(n).ok()),
                    _ => Ok(None),
                }
            }
            other => match other.as_i64() {
                Ok(n) if n >= 0 => Ok(usize::try_from(n).ok()),
                _ => Ok(None),
            },
        }
    }

    fn read_from_object_stream(
        &self,
        expected_obj_num: u32,
        obj_stm_num: u32,
        index: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Rc<PdfIndirectObject>> {
        let decoded = self.load_object_stream(obj_stm_num, active_objects, depth + 1)?;

        let idx = usize::try_from(index)
            .map_err(|_| PdfError::CrossReference(format!("invalid object stream index {index}")))?;
        let (found_num, rel_offset) = *decoded.index.get(idx).ok_or_else(|| {
            PdfError::CrossReference(format!(
                "object {expected_obj_num} index {index} out of range in ObjStm {obj_stm_num}"
            ))
        })?;
        if found_num != expected_obj_num {
            return Err(PdfError::CrossReference(format!(
                "wrong object {found_num} at index {index} in ObjStm {obj_stm_num}, expected {expected_obj_num}"
            )));
        }

        let start = decoded
            .first
            .checked_add(rel_offset)
            .filter(|&p| p <= decoded.data.len())
            .ok_or_else(|| {
                PdfError::CrossReference(format!(
                    "object {expected_obj_num} offset out of range in ObjStm {obj_stm_num}"
                ))
            })?;

        let mut tok = SliceTokenizer::new(&decoded.data, start, &self.stream_scans);
        let mut vc = 0;
        let val = tok
            .read_value(&self.limits, 0, &mut vc, &mut |_| Ok(None))?
            .ok_or_else(|| {
                PdfError::CrossReference(format!(
                    "unexpected EOF reading object {expected_obj_num} from ObjStm {obj_stm_num}"
                ))
            })?;

        Ok(Rc::new(PdfIndirectObject::new(expected_obj_num, 0, val)))
    }

    /// Reads and decodes an object stream once; later objects are read from the shared copy.
    fn load_object_stream(
        &self,
        obj_stm_num: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Rc<DecodedObjectStream>> {
        if let Some(cached) = self.obj_streams_cache.borrow().get(&obj_stm_num) {
            return Ok(Rc::clone(cached));
        }

        // PDF 32000-1 7.5.7: an object stream shall not itself be stored in an object stream.
        let entry = self
            .cross_reference()?
            .get_entry(obj_stm_num)
            .ok_or_else(|| PdfError::CrossReference(format!("object (id:{obj_stm_num}) not found")))?;
        if !matches!(entry, XrefEntry::Uncompressed { .. }) {
            return Err(PdfError::CrossReference(format!(
                "object stream {obj_stm_num} is stored inside another object stream"
            )));
        }

        let object = self.get_indirect_object_guarded(obj_stm_num, active_objects, depth)?;
        let stream = match &object.value {
            PdfValue::Stream(s) => s,
            _ => {
                return Err(PdfError::CrossReference(format!(
                    "object {obj_stm_num} referenced as ObjStm is not a stream"
                )));
            }
        };

        let is_obj_stm = matches!(stream.dict.get("Type"), Some(PdfValue::Name(n)) if n == "ObjStm");
        if !is_obj_stm {
            return Err(PdfError::CrossReference(format!(
                "object {obj_stm_num} does not have /Type /ObjStm"
            )));
        }

        let n = stream
            .dict
            .get("N")
            .ok_or_else(|| PdfError::CrossReference("missing /N in ObjStm".to_owned()))?
            .as_i64()?;
        if n < 0 || n as u64 > self.limits.max_object_stream_objects as u64 {
            return Err(PdfError::LimitExceeded(format!(
                "ObjStm /N ({n}) exceeds the maximum number of objects in an object stream ({})",
                self.limits.max_object_stream_objects
            )));
        }

        let first_i64 = stream
            .dict
            .get("First")
            .ok_or_else(|| PdfError::CrossReference("missing /First in ObjStm".to_owned()))?
            .as_i64()?;
        let first = usize::try_from(first_i64)
            .map_err(|_| PdfError::CrossReference(format!("invalid /First {first_i64} in ObjStm")))?;

        let decoded_bytes = self.decode_stream(stream)?;
        if first > decoded_bytes.len() {
            return Err(PdfError::CrossReference(
                "ObjStm /First offset exceeds decoded stream length".to_owned(),
            ));
        }

        // The header ends at /First; the objects follow it.
        let mut header_tok = SliceTokenizer::new(&decoded_bytes[..first], 0, &self.stream_scans);
        let mut index: Vec<(u32, usize)> = Vec::new();
        let mut vc = 0;
        for _ in 0..n {
            let num_val = header_tok
                .read_value(&self.limits, 0, &mut vc, &mut |_| Ok(None))?
                .ok_or_else(|| {
                    PdfError::CrossReference("truncated ObjStm header (object number)".to_owned())
                })?;
            let off_val = header_tok
                .read_value(&self.limits, 0, &mut vc, &mut |_| Ok(None))?
                .ok_or_else(|| PdfError::CrossReference("truncated ObjStm header (offset)".to_owned()))?;
            let obj_num = u32::try_from(num_val.as_i64()?)
                .map_err(|_| PdfError::CrossReference("invalid object number in ObjStm header".to_owned()))?;
            let rel_off = usize::try_from(off_val.as_i64()?)
                .map_err(|_| PdfError::CrossReference("invalid offset in ObjStm header".to_owned()))?;
            index.push((obj_num, rel_off));
        }

        let decoded = Rc::new(DecodedObjectStream {
            first,
            data: decoded_bytes,
            index,
        });
        self.obj_streams_cache
            .borrow_mut()
            .insert(obj_stm_num, Rc::clone(&decoded));
        Ok(decoded)
    }

    /// Resolves indirect references and indirect objects recursively (`PdfType::resolve` in PHP).
    ///
    /// Detects cycles and enforces `ParserLimits::max_indirect_ref_depth`.
    pub fn resolve(&self, value: &PdfValue) -> Result<PdfValue> {
        Ok(self.resolve_node(value)?.value().clone())
    }

    /// The same resolution, without copying the value.
    pub(crate) fn resolve_node<'v>(&self, value: &'v PdfValue) -> Result<Resolved<'v>> {
        self.follow(value, &mut HashSet::new(), 0)
    }

    /// Follows references one step at a time. A borrowed result refers into the object loaded at
    /// this step, which the caller then returns as that object's owner.
    fn follow<'a>(
        &self,
        value: &'a PdfValue,
        visited: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<Resolved<'a>> {
        if depth > self.limits.max_indirect_ref_depth {
            return Err(PdfError::LimitExceeded(format!(
                "indirect reference resolution depth exceeds maximum ({})",
                self.limits.max_indirect_ref_depth
            )));
        }

        match value {
            PdfValue::IndirectRef(r) => {
                if !visited.insert(r.object_number) {
                    return Err(PdfError::CycleDetected(format!(
                        "indirect reference recursion detected ({})",
                        r.object_number
                    )));
                }
                let object = self.object_rc(r.object_number)?;
                match self.follow(&object.value, visited, depth + 1)?.into_object() {
                    Some(inner) => Ok(Resolved::Object(inner)),
                    // A borrowed result points into `object`, which is returned as its owner.
                    None => Ok(Resolved::Object(object)),
                }
            }
            PdfValue::IndirectObject(object) => {
                if !visited.insert(object.object_number) {
                    return Err(PdfError::CycleDetected(format!(
                        "indirect reference recursion detected ({})",
                        object.object_number
                    )));
                }
                self.follow(&object.value, visited, depth + 1)
            }
            other => Ok(Resolved::Borrowed(other)),
        }
    }

    /// Resolves an indirect reference chain, stopping at the [`PdfIndirectObject`] if `stop_at_indirect` is true.
    pub fn resolve_with_stop(&self, value: &PdfValue, stop_at_indirect: bool) -> Result<PdfValue> {
        if stop_at_indirect {
            return match value {
                PdfValue::IndirectRef(r) => {
                    let object = self.object_rc(r.object_number)?;
                    Ok(PdfValue::IndirectObject(Box::new((*object).clone())))
                }
                other => Ok(other.clone()),
            };
        }
        self.resolve(value)
    }

    /// Flattens indirect object references recursively into direct PDF values (`PdfType::flatten` in PHP).
    ///
    /// Rejects streams (which cannot be represented as direct objects) and cyclic structures, and
    /// visits at most `ParserLimits::max_nested_objects_count` values.
    pub fn flatten(&self, value: &PdfValue) -> Result<PdfValue> {
        let mut visited = HashSet::new();
        self.flatten_guarded(value, &mut visited, 0, &mut 0)
    }

    fn flatten_guarded(
        &self,
        value: &PdfValue,
        visited: &mut HashSet<u32>,
        depth: usize,
        budget: &mut usize,
    ) -> Result<PdfValue> {
        *budget = budget.saturating_add(1);
        if *budget > self.limits.max_nested_objects_count {
            return Err(PdfError::LimitExceeded(format!(
                "flatten visits more values than the maximum ({})",
                self.limits.max_nested_objects_count
            )));
        }
        if depth > self.limits.max_nested_object_level {
            return Err(PdfError::LimitExceeded(format!(
                "flatten nesting depth exceeds maximum ({})",
                self.limits.max_nested_object_level
            )));
        }

        match value {
            PdfValue::IndirectRef(r) => {
                if !visited.insert(r.object_number) {
                    return Err(PdfError::CycleDetected(format!(
                        "cyclic reference during flatten ({})",
                        r.object_number
                    )));
                }
                let resolved = self.resolve(value)?;
                let flat = self.flatten_guarded(&resolved, visited, depth + 1, budget)?;
                visited.remove(&r.object_number);
                Ok(flat)
            }
            PdfValue::IndirectObject(obj) => self.flatten_guarded(&obj.value, visited, depth + 1, budget),
            PdfValue::Dictionary(dict) => {
                let mut out = PdfDictionary::new();
                for (k, v) in dict.iter() {
                    out.insert(k.to_owned(), self.flatten_guarded(v, visited, depth + 1, budget)?);
                }
                Ok(PdfValue::Dictionary(out))
            }
            PdfValue::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(self.flatten_guarded(item, visited, depth + 1, budget)?);
                }
                Ok(PdfValue::Array(out))
            }
            PdfValue::Stream(_) => Err(PdfError::Type(
                "stream object cannot be flattened to a direct object".to_owned(),
            )),
            other => Ok(other.clone()),
        }
    }

    /// Decodes a [`PdfStream`] by resolving its `/Filter` and `/DecodeParms` and applying all filters.
    pub fn unfilter_stream(&self, stream: &PdfStream) -> Result<Vec<u8>> {
        let mut decoded_bytes = self.decoded_bytes.get();
        let result = self.unfilter_stream_counted(stream, &mut decoded_bytes);
        self.decoded_bytes.set(decoded_bytes);
        result
    }

    fn unfilter_stream_counted(&self, stream: &PdfStream, decoded_bytes: &mut u64) -> Result<Vec<u8>> {
        let mut resolved_dict = stream.dict.clone();
        if let Some(f) = stream.dict.get("Filter") {
            resolved_dict.insert("Filter", self.resolve(f)?);
        }
        if let Some(dp) = stream.dict.get("DecodeParms")
            && let rdp = self.resolve(dp)?
        {
            let rdp = match rdp {
                PdfValue::Array(items) => {
                    let mut resolved_items = Vec::with_capacity(items.len());
                    for item in items {
                        resolved_items.push(self.resolve(&item)?);
                    }
                    PdfValue::Array(resolved_items)
                }
                other => other,
            };
            resolved_dict.insert("DecodeParms", rdp);
        }
        decode_stream_filters_counted(&stream.data, &resolved_dict, &self.limits, decoded_bytes)
    }
}

/// The `%PDF-N.M` pattern in a header line, as `preg_match('/%PDF-(\d)\.(\d)/')` finds it.
fn header_version(header: &str) -> Option<(u8, u8)> {
    let bytes = header.as_bytes();
    let mut from = 0;
    while let Some(at) = header[from..].find("%PDF-") {
        let at = from + at + 5;
        if let (Some(major @ b'0'..=b'9'), Some(b'.'), Some(minor @ b'0'..=b'9')) =
            (bytes.get(at), bytes.get(at + 1), bytes.get(at + 2))
        {
            return Some((major - b'0', minor - b'0'));
        }
        from = at;
    }
    None
}

/// A number as PHP's `(int)` cast reads it: the leading integer part, or 0 when there is none.
pub(crate) fn php_int_prefix(text: &str) -> i64 {
    let text = text.trim_start_matches([' ', '\t', '\n', '\r', '\0', '\x0B']);
    let negative = text.starts_with('-');
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let end = digits.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return 0;
    }
    let mut value: i64 = 0;
    for b in digits[..end].bytes() {
        value = value.wrapping_mul(10).wrapping_add(i64::from(b - b'0'));
    }
    if negative { -value } else { value }
}
