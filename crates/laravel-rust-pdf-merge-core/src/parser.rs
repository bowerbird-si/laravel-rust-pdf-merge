//! Core PDF parser with indirect object resolution, object streams, and security bounds.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/PdfParser.php`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use crate::error::{PdfError, Result};
use crate::filters::decode_stream_filters;
use crate::limits::ParserLimits;
use crate::tokenizer::{SliceTokenizer, find_subslice};
use crate::types::{PdfDictionary, PdfIndirectObject, PdfStream, PdfValue, unescape_pdf_name};
use crate::xref::{CrossReference, XrefEntry};

/// Decoded contents of a PDF 1.5+ `/Type /ObjStm` compressed object stream.
#[derive(Debug, Clone)]
struct DecodedObjectStream {
    first: usize,
    data: Vec<u8>,
    /// Index of `(object_number, relative_offset_from_first)` entries in order.
    index: Vec<(u32, usize)>,
}

/// PDF parser for reading cross-references, catalog, indirect objects, and streams (`PdfParser` in PHP).
#[derive(Debug)]
pub struct PdfParser {
    data: Vec<u8>,
    limits: ParserLimits,
    file_header: RefCell<Option<(usize, String)>>,
    xref: RefCell<Option<CrossReference>>,
    objects_cache: RefCell<HashMap<u32, PdfIndirectObject>>,
    obj_streams_cache: RefCell<HashMap<u32, DecodedObjectStream>>,
    objects_parsed_count: RefCell<usize>,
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
            objects_parsed_count: RefCell::new(0),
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

    /// Resolves and returns `(file_header_offset, header_line)`.
    fn resolve_file_header(&self) -> Result<(usize, String)> {
        if let Some(cached) = self.file_header.borrow().clone() {
            return Ok(cached);
        }

        // Match FPDI's bounded scan (up to 100_000 bytes for `%PDF-`)
        let scan_end = self.data.len().min(100_000);
        let offset = find_subslice(&self.data[..scan_end], b"%PDF-")
            .ok_or_else(|| PdfError::Parser("unable to find PDF file header".to_owned()))?;

        let mut tok = SliceTokenizer::new(&self.data, offset);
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
        let parsed = CrossReference::parse(&self.data, header_offset, &self.limits)?;
        *self.xref.borrow_mut() = Some(parsed.clone());
        Ok(parsed)
    }

    /// Returns the PDF version as `(major, minor)` (`PdfParser::getPdfVersion` in PHP).
    ///
    /// Honors the `/Version` entry in the document catalog if present.
    pub fn pdf_version(&self) -> Result<(u8, u8)> {
        let (_, header) = self.resolve_file_header()?;
        let Some(idx) = header.find("%PDF-") else {
            return Err(PdfError::Parser(
                "unable to extract PDF version from file header".to_owned(),
            ));
        };
        let rest = &header[idx + 5..];
        let bytes = rest.as_bytes();
        if bytes.len() < 3 || !bytes[0].is_ascii_digit() || bytes[1] != b'.' || !bytes[2].is_ascii_digit() {
            return Err(PdfError::Parser(
                "unable to extract PDF version from file header".to_owned(),
            ));
        }
        let mut major = bytes[0] - b'0';
        let mut minor = bytes[2] - b'0';

        let catalog = self.catalog()?;
        if let Some(ver_val) = catalog.get("Version") {
            let resolved = self.resolve(ver_val)?;
            if let PdfValue::Name(name) = resolved {
                let unescaped = unescape_pdf_name(&name);
                let parts: Vec<&str> = unescaped.split('.').collect();
                if parts.len() == 2
                    && let (Ok(maj), Ok(min)) = (parts[0].parse::<u8>(), parts[1].parse::<u8>())
                {
                    major = maj;
                    minor = min;
                }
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
        let resolved = self.resolve(root_val)?;
        match resolved {
            PdfValue::Dictionary(d) => Ok(d),
            _ => Err(PdfError::Type("catalog /Root must be a dictionary".to_owned())),
        }
    }

    /// Retrieves an indirect object by object number (`PdfParser::getIndirectObject` in PHP).
    pub fn get_indirect_object(&self, object_number: u32) -> Result<PdfIndirectObject> {
        let mut active = HashSet::new();
        self.get_indirect_object_guarded(object_number, &mut active, 0)
    }

    fn get_indirect_object_guarded(
        &self,
        object_number: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<PdfIndirectObject> {
        if let Some(cached) = self.objects_cache.borrow().get(&object_number) {
            return Ok(cached.clone());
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

        if let Ok(ref obj) = result {
            let mut count = self.objects_parsed_count.borrow_mut();
            *count = count.saturating_add(1);
            if *count > self.limits.max_object_count {
                return Err(PdfError::LimitExceeded(format!(
                    "parsed indirect object count exceeds maximum ({})",
                    self.limits.max_object_count
                )));
            }
            self.objects_cache.borrow_mut().insert(object_number, obj.clone());
        }
        result
    }

    fn load_indirect_object_inner(
        &self,
        object_number: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<PdfIndirectObject> {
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
                let mut tok = SliceTokenizer::new(&self.data, abs_offset);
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
                        Ok(*obj)
                    }
                    _ => Err(PdfError::CrossReference(format!(
                        "object (id:{object_number}) not found at offset {offset}"
                    ))),
                }
            }
            XrefEntry::Compressed { object_stream, index } => {
                self.read_from_object_stream(object_number, object_stream, index, active_objects, depth + 1)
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
        let resolved = match len_val {
            PdfValue::IndirectRef(r) => {
                let obj = self.get_indirect_object_guarded(r.object_number, active_objects, depth)?;
                obj.value
            }
            other => other.clone(),
        };
        match resolved.as_i64() {
            Ok(n) if n >= 0 => Ok(usize::try_from(n).ok()),
            _ => Ok(None),
        }
    }

    fn read_from_object_stream(
        &self,
        expected_obj_num: u32,
        obj_stm_num: u32,
        index: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<PdfIndirectObject> {
        let decoded = self.load_object_stream(obj_stm_num, active_objects, depth)?;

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

        let mut tok = SliceTokenizer::new(&decoded.data, start);
        let mut vc = 0;
        let val = tok
            .read_value(&self.limits, 0, &mut vc, &mut |_| Ok(None))?
            .ok_or_else(|| {
                PdfError::CrossReference(format!(
                    "unexpected EOF reading object {expected_obj_num} from ObjStm {obj_stm_num}"
                ))
            })?;

        Ok(PdfIndirectObject::new(expected_obj_num, 0, val))
    }

    fn load_object_stream(
        &self,
        obj_stm_num: u32,
        active_objects: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<DecodedObjectStream> {
        if let Some(cached) = self.obj_streams_cache.borrow().get(&obj_stm_num) {
            return Ok(cached.clone());
        }

        let obj = self.get_indirect_object_guarded(obj_stm_num, active_objects, depth)?;
        let stream = match obj.value {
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

        let n_i64 = stream
            .dict
            .get("N")
            .ok_or_else(|| PdfError::CrossReference("missing /N in ObjStm".to_owned()))?
            .as_i64()?;
        let n = usize::try_from(n_i64)
            .map_err(|_| PdfError::CrossReference(format!("invalid /N {n_i64} in ObjStm")))?;
        if n > self.limits.max_object_count {
            return Err(PdfError::LimitExceeded(format!(
                "ObjStm /N ({n}) exceeds maximum object count ({})",
                self.limits.max_object_count
            )));
        }

        let first_i64 = stream
            .dict
            .get("First")
            .ok_or_else(|| PdfError::CrossReference("missing /First in ObjStm".to_owned()))?
            .as_i64()?;
        let first = usize::try_from(first_i64)
            .map_err(|_| PdfError::CrossReference(format!("invalid /First {first_i64} in ObjStm")))?;

        let decoded_bytes = decode_stream_filters(&stream.data, &stream.dict, &self.limits)?;
        if first > decoded_bytes.len() {
            return Err(PdfError::CrossReference(
                "ObjStm /First offset exceeds decoded stream length".to_owned(),
            ));
        }

        let mut header_tok = SliceTokenizer::new(&decoded_bytes[..first], 0);
        let mut index = Vec::with_capacity(n);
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

        let decoded = DecodedObjectStream {
            first,
            data: decoded_bytes,
            index,
        };
        self.obj_streams_cache
            .borrow_mut()
            .insert(obj_stm_num, decoded.clone());
        Ok(decoded)
    }

    /// Resolves indirect references and indirect objects recursively (`PdfType::resolve` in PHP).
    ///
    /// Detects cycles and enforces `ParserLimits::max_indirect_ref_depth`.
    pub fn resolve(&self, value: &PdfValue) -> Result<PdfValue> {
        let mut visited = HashSet::new();
        self.resolve_guarded(value, &mut visited, 0)
    }

    /// Resolves an indirect reference chain, stopping at the [`PdfIndirectObject`] if `stop_at_indirect` is true.
    pub fn resolve_with_stop(&self, value: &PdfValue, stop_at_indirect: bool) -> Result<PdfValue> {
        if stop_at_indirect {
            return match value {
                PdfValue::IndirectRef(r) => {
                    let obj = self.get_indirect_object(r.object_number)?;
                    Ok(PdfValue::IndirectObject(Box::new(obj)))
                }
                other => Ok(other.clone()),
            };
        }
        self.resolve(value)
    }

    pub(crate) fn resolve_guarded(
        &self,
        value: &PdfValue,
        visited: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<PdfValue> {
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
                let obj = self.get_indirect_object(r.object_number)?;
                self.resolve_guarded(&obj.value, visited, depth + 1)
            }
            PdfValue::IndirectObject(obj) => {
                if !visited.insert(obj.object_number) {
                    return Err(PdfError::CycleDetected(format!(
                        "indirect reference recursion detected ({})",
                        obj.object_number
                    )));
                }
                self.resolve_guarded(&obj.value, visited, depth + 1)
            }
            other => Ok(other.clone()),
        }
    }

    /// Flattens indirect object references recursively into direct PDF values (`PdfType::flatten` in PHP).
    ///
    /// Rejects streams (which cannot be represented as direct objects) and cyclic structures.
    pub fn flatten(&self, value: &PdfValue) -> Result<PdfValue> {
        let mut visited = HashSet::new();
        self.flatten_guarded(value, &mut visited, 0)
    }

    fn flatten_guarded(
        &self,
        value: &PdfValue,
        visited: &mut HashSet<u32>,
        depth: usize,
    ) -> Result<PdfValue> {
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
                let flat = self.flatten_guarded(&resolved, visited, depth + 1)?;
                visited.remove(&r.object_number);
                Ok(flat)
            }
            PdfValue::IndirectObject(obj) => self.flatten_guarded(&obj.value, visited, depth + 1),
            PdfValue::Dictionary(dict) => {
                let mut out = PdfDictionary::new();
                for (k, v) in dict.iter() {
                    out.insert(k.to_owned(), self.flatten_guarded(v, visited, depth + 1)?);
                }
                Ok(PdfValue::Dictionary(out))
            }
            PdfValue::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    out.push(self.flatten_guarded(item, visited, depth + 1)?);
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
        let mut resolved_dict = stream.dict.clone();
        if let Some(f) = stream.dict.get("Filter") {
            let rf = self.resolve(f)?;
            resolved_dict.insert("Filter", rf);
        }
        if let Some(dp) = stream.dict.get("DecodeParms") {
            let rdp = self.resolve(dp)?;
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
        decode_stream_filters(&stream.data, &resolved_dict, &self.limits)
    }
}
