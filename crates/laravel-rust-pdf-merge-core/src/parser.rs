//! Core PDF parser with indirect object resolution, object streams, and security bounds.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/PdfParser.php`.

use std::cell::{Cell, Ref, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::error::{PdfError, Result};
use crate::filters::{DecodeCost, check_decoded_total, decode_stream_filters_counted};
use crate::limits::{MAX_CHAIN_STEPS, MAX_LINK_VALUES, ParserLimits};
use crate::tokenizer::{
    SliceTokenizer, StreamScanMemo, check_bytes_covered, find_subslice, parse_pdf_number,
};
use crate::types::{PdfDictionary, PdfIndirectObject, PdfStream, PdfValue, unescape_pdf_name};
use crate::xref::{CrossReference, XrefEntry};

/// Bytes searched for the `%PDF-` header: FPDI reads the document 100 bytes at a time, at most
/// 1000 times, before it gives up.
const HEADER_SCAN_BYTES: usize = 100_100;

/// Deepest nesting [`PdfParser::flatten`] follows. Each level is an indirect object, or a
/// container inside one; FPDI has no limit and runs out of stack on a long chain.
const MAX_FLATTEN_DEPTH: usize = 512;

/// What reading a document took so far ([`PdfParser::read_cost`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadCost {
    /// Bytes that reads and searches covered. An honest document reads each of its bytes once or twice.
    pub bytes_covered: u64,
    /// Bytes that decoding streams produced.
    pub bytes_decoded: u64,
    /// Steps taken beyond the first in chains of references, and beyond the free nodes of walks
    /// up `/Parent` or down `/Pages`.
    pub chain_steps: u64,
    /// Values that the links of the document hold.
    pub link_values: u64,
}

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
    page_cache: RefCell<HashMap<u32, Vec<u8>>>,
    cached_bytes: Cell<usize>,
    stream_scans: StreamScanMemo,
    /// Steps taken beyond the first in a reference chain and beyond the free nodes of a page tree walk.
    chain_steps: Cell<u64>,
    /// Values flattened for the links of the document and numbers of their quad points.
    link_values: Cell<u64>,
    /// Bytes of URIs and strings that the links hold for the output.
    link_bytes: Cell<u64>,
    /// A limit passed while a read passed errors over; the next answer that can be an error carries it.
    limit_passed: RefCell<Option<PdfError>>,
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
            page_cache: RefCell::default(),
            cached_bytes: Cell::new(0),
            stream_scans: StreamScanMemo::default(),
            chain_steps: Cell::new(0),
            link_values: Cell::new(0),
            link_bytes: Cell::new(0),
            limit_passed: RefCell::new(None),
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

    /// Refuses the document once reading it covered more bytes than [`check_bytes_covered`] allows.
    fn check_read_cost(&self) -> Result<()> {
        check_bytes_covered(
            self.stream_scans.covered(),
            self.data.len(),
            self.decoded_bytes.get(),
        )
    }

    /// Counts a step of a chain: a reference followed onto another, or a node of a page tree walk
    /// beyond its free ones.
    pub(crate) fn charge_chain_step(&self) -> Result<()> {
        let steps = self.chain_steps.get().saturating_add(1);
        self.chain_steps.set(steps);
        if steps > MAX_CHAIN_STEPS {
            return Err(PdfError::LimitExceeded(format!(
                "following references and walking the page tree took more than {MAX_CHAIN_STEPS} steps"
            )));
        }
        Ok(())
    }

    /// Counts a value a link holds: one of its flattened dictionary, or a number of its quad points.
    pub(crate) fn charge_link_value(&self) -> Result<()> {
        let values = self.link_values.get().saturating_add(1);
        self.link_values.set(values);
        if values > MAX_LINK_VALUES {
            return Err(PdfError::LimitExceeded(format!(
                "the links of this document hold more than {MAX_LINK_VALUES} values"
            )));
        }
        Ok(())
    }

    /// Counts bytes that a link holds for the output, its URI and its strings, against
    /// [`ParserLimits::max_output_bytes`] as the bytes of the output are counted.
    pub(crate) fn charge_link_bytes(&self, bytes: usize) -> Result<()> {
        let held = self.link_bytes.get().saturating_add(bytes as u64);
        self.link_bytes.set(held);
        if held > self.limits.max_output_bytes as u64 {
            return Err(PdfError::LimitExceeded(format!(
                "links hold more than {} bytes for the output",
                self.limits.max_output_bytes
            )));
        }
        Ok(())
    }

    /// Counts bytes that a read went over without the tokenizer moving, a filter's input or the
    /// values a loop looked at, and refuses the document once the count passes its limit.
    pub(crate) fn charge_covered(&self, bytes: usize) -> Result<()> {
        self.stream_scans.cover(bytes);
        self.check_read_cost()
    }

    /// Keeps a limit that was passed where an error only leaves a link out.
    pub(crate) fn pass_over(&self, error: PdfError) {
        if matches!(error, PdfError::LimitExceeded(_)) {
            *self.limit_passed.borrow_mut() = Some(error);
        }
    }

    /// What a reader that passes errors over answers with one: a limit that was passed is the
    /// error, anything else is `none`.
    pub(crate) fn passed_over<T>(&self, error: PdfError, none: T) -> Result<T> {
        match error {
            exceeded @ PdfError::LimitExceeded(_) => Err(exceeded),
            _ => Ok(none),
        }
    }

    /// The limit that was passed while errors were passed over, if one was.
    pub(crate) fn take_passed_limit(&self) -> Result<()> {
        match self.limit_passed.borrow_mut().take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// What reading the document took so far, each count against the limit that stops it.
    #[must_use]
    pub fn read_cost(&self) -> ReadCost {
        ReadCost {
            bytes_covered: self.stream_scans.covered(),
            bytes_decoded: self.decoded_bytes.get(),
            chain_steps: self.chain_steps.get(),
            link_values: self.link_values.get(),
        }
    }

    /// Decodes a stream's bytes with its filters, charging what they produce to the document's total.
    pub(crate) fn decode_stream(&self, stream: &PdfStream) -> Result<Vec<u8>> {
        let mut decoded_bytes = self.decoded_bytes.get();
        // A document that decoded more than it may decodes nothing more.
        check_decoded_total(&decoded_bytes, &self.limits)?;
        let result = decode_stream_filters_counted(
            stream.raw()?,
            &stream.dict,
            &self.limits,
            &mut decoded_bytes,
            DecodeCost {
                scans: &self.stream_scans,
                input_bytes: self.data.len(),
                raw_read_before: stream.note_decode(),
            },
        );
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
        // PHP reads at most 1024 bytes of the header line.
        let line = tok
            .read_line_max(1024)
            .map(|b| String::from_utf8_lossy(b).trim().to_owned())
            .unwrap_or_default();

        *self.file_header.borrow_mut() = Some((offset, line.clone()));
        Ok((offset, line))
    }

    /// Returns a copy of the parsed [`CrossReference`] (`PdfParser::getCrossReference` in PHP).
    ///
    /// A document with many objects has a table with as many entries, so reading an object
    /// takes the two values it needs from the table in place instead of going through here.
    pub fn cross_reference(&self) -> Result<CrossReference> {
        Ok(self.xref()?.clone())
    }

    /// The cross-reference table, parsed once.
    ///
    /// The borrow is shared: a nested read of the table takes the same kind. Drop the borrow
    /// before reading an object, since that reads the table again.
    fn xref(&self) -> Result<Ref<'_, CrossReference>> {
        if self.xref.borrow().is_none() {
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
            *self.xref.borrow_mut() = Some(parsed?);
        }
        Ref::filter_map(self.xref.borrow(), Option::as_ref)
            .map_err(|_| PdfError::CrossReference("cross-reference table is missing".to_owned()))
    }

    /// Returns the PDF version as `(major, minor)` (`PdfParser::getPdfVersion` in PHP).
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
        // Without /Root there is only null to resolve, which is no dictionary either.
        let root_val = self
            .xref()?
            .trailer()
            .get("Root")
            .cloned()
            .unwrap_or(PdfValue::Null);
        match self.resolve_node(&root_val)?.value() {
            PdfValue::Dictionary(d) => Ok(d.clone()),
            _ => Err(PdfError::Type("dictionary value expected".to_owned())),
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
        self.load_guarded(object_number, &mut HashSet::new(), false)
    }

    /// Reads an object, once per object number while it is being read.
    ///
    /// `active` holds the objects whose reading needs this one. With `for_length` the object is
    /// read only to resolve the `/Length` of a stream: its own length is not resolved, so that
    /// streams whose `/Length` points at other streams cannot nest these reads. PHP reads the
    /// bytes of a stream only when they are used and never nests either.
    fn load_guarded(
        &self,
        object_number: u32,
        active: &mut HashSet<u32>,
        for_length: bool,
    ) -> Result<Rc<PdfIndirectObject>> {
        if let Some(cached) = self.objects_cache.borrow().get(&object_number) {
            return Ok(Rc::clone(cached));
        }
        if !active.insert(object_number) {
            return Err(PdfError::CycleDetected(format!(
                "indirect object recursion detected ({object_number})"
            )));
        }

        let result = self.load_indirect_object_inner(object_number, active, for_length);
        active.remove(&object_number);

        if let Ok(object) = &result {
            self.check_read_cost()?;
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
        for_length: bool,
    ) -> Result<Rc<PdfIndirectObject>> {
        // The entry and the header offset are copied first: nothing stays borrowed from the
        // table while the object, and whatever its `/Length` refers to, are read.
        let (entry, header_offset) = {
            let xref = self.xref()?;
            (xref.get_entry(object_number), xref.effective_header_offset)
        };
        let entry = entry
            .ok_or_else(|| PdfError::CrossReference(format!("object (id:{object_number}) not found")))?;
        let not_found = |reason: &str| {
            PdfError::CrossReference(format!(
                "object (id:{object_number}) not found at location ({reason})"
            ))
        };

        match entry {
            XrefEntry::Uncompressed { offset, .. } => {
                let abs_offset = offset.saturating_add(header_offset);
                if abs_offset >= self.data.len() {
                    return Err(not_found(&offset.to_string()));
                }
                let mut tok = SliceTokenizer::new(&self.data, abs_offset, &self.stream_scans);
                let mut vc = 0;
                // FPDI turns a type error here, the data ending inside the object included, into
                // "not found at location" (`CrossReference::getIndirectObject`).
                let read = tok.read_value(&self.limits, 0, &mut vc, &mut |dict| {
                    if for_length {
                        Ok(None)
                    } else {
                        self.resolve_stream_length(dict, active_objects)
                    }
                });
                // An object counts with every byte its reading covered, also when it failed. A
                // failed read is not kept, so a document can name the object again and again.
                self.stream_scans.cover(tok.pos().saturating_sub(abs_offset));
                self.check_read_cost()?;
                let val = read
                    .map_err(|e| match e {
                        PdfError::Type(_) | PdfError::Parser(_) => not_found(&offset.to_string()),
                        other => other,
                    })?
                    .ok_or_else(|| not_found(&offset.to_string()))?;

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
                    _ => Err(not_found(&offset.to_string())),
                }
            }
            XrefEntry::Compressed { object_stream, index } => {
                self.read_from_object_stream(object_number, object_stream, index, active_objects)
            }
        }
    }

    /// The length a stream's dictionary declares, as `PdfStream::getStream` resolves it (`None`
    /// when it names none, so that the stream is taken to end at `endstream`).
    fn resolve_stream_length(
        &self,
        dict: &PdfDictionary,
        active_objects: &mut HashSet<u32>,
    ) -> Result<Option<usize>> {
        let Some(len_val) = dict.get("Length") else {
            return Ok(None);
        };
        let numeric = |value: &PdfValue| match value.as_i64() {
            Ok(n) if n >= 0 => Ok(usize::try_from(n).ok()),
            _ => Ok(None),
        };
        match len_val {
            // The reference leads to an object that is being read: a fresh read of it, as PHP
            // does, ends at the stream keyword, so the result is the stream, which is no length.
            PdfValue::IndirectRef(r) if active_objects.contains(&r.object_number) => Ok(None),
            PdfValue::IndirectRef(r) => {
                let object = self.load_guarded(r.object_number, active_objects, true)?;
                numeric(self.follow(&object.value, &mut HashSet::new())?.value())
            }
            other => numeric(other),
        }
    }

    fn read_from_object_stream(
        &self,
        expected_obj_num: u32,
        obj_stm_num: u32,
        index: u32,
        active_objects: &mut HashSet<u32>,
    ) -> Result<Rc<PdfIndirectObject>> {
        let decoded = self.load_object_stream(obj_stm_num, active_objects)?;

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

        // The searches belong to this buffer; the count of bytes covered is the document's.
        let scans = StreamScanMemo::sharing(&self.stream_scans);
        let mut tok = SliceTokenizer::new(&decoded.data, start, &scans);
        let mut vc = 0;
        let read = tok.read_value(&self.limits, 0, &mut vc, &mut |_| Ok(None));
        // An object counts with every byte its reading covered, also when it failed.
        scans.cover(tok.pos().saturating_sub(start));
        self.check_read_cost()?;
        let val = read?.ok_or_else(|| {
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
    ) -> Result<Rc<DecodedObjectStream>> {
        if let Some(cached) = self.obj_streams_cache.borrow().get(&obj_stm_num) {
            return Ok(Rc::clone(cached));
        }

        // PDF 32000-1 7.5.7: an object stream shall not itself be stored in an object stream.
        let entry = self
            .xref()?
            .get_entry(obj_stm_num)
            .ok_or_else(|| PdfError::CrossReference(format!("object (id:{obj_stm_num}) not found")))?;
        if !matches!(entry, XrefEntry::Uncompressed { .. }) {
            return Err(PdfError::CrossReference(format!(
                "object stream {obj_stm_num} is stored inside another object stream"
            )));
        }

        let object = self.load_guarded(obj_stm_num, active_objects, false)?;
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

        // The searches belong to this buffer; the count of bytes covered is the document's.
        let scans = StreamScanMemo::sharing(&self.stream_scans);
        // The header ends at /First; the objects follow it.
        let mut header_tok = SliceTokenizer::new(&decoded_bytes[..first], 0, &scans);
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
        self.stream_scans.cover(first);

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

    /// Resolves indirect references and indirect objects (`PdfType::resolve` in PHP).
    pub fn resolve(&self, value: &PdfValue) -> Result<PdfValue> {
        Ok(self.resolve_node(value)?.value().clone())
    }

    /// The same resolution, without copying the value.
    pub(crate) fn resolve_node<'v>(&self, value: &'v PdfValue) -> Result<Resolved<'v>> {
        self.follow(value, &mut HashSet::new())
    }

    /// Follows references one at a time, without nesting a call per reference. A borrowed result
    /// refers into the value the caller passed; otherwise the object loaded last owns it.
    ///
    /// `visited` collects every object on the way, so that one call chain shares it with the next.
    pub(crate) fn follow<'a>(&self, value: &'a PdfValue, visited: &mut HashSet<u32>) -> Result<Resolved<'a>> {
        // The object loaded at the previous step, if there was one.
        let mut owner: Option<Rc<PdfIndirectObject>> = None;
        loop {
            if let Some(object) = &owner {
                match unwrap_embedded(&object.value, visited)? {
                    PdfValue::IndirectRef(r) => {
                        // A reference followed onto another: a step of a chain.
                        self.charge_chain_step()?;
                        note_visited(visited, r.object_number)?;
                        owner = Some(self.object_rc(r.object_number)?);
                    }
                    _ => return Ok(Resolved::Object(Rc::clone(object))),
                }
                continue;
            }
            match unwrap_embedded(value, visited)? {
                PdfValue::IndirectRef(r) => {
                    note_visited(visited, r.object_number)?;
                    owner = Some(self.object_rc(r.object_number)?);
                }
                other => return Ok(Resolved::Borrowed(other)),
            }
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
    /// Rejects streams (which cannot be represented as direct objects) and cyclic structures. PHP
    /// follows references without a limit and loops forever on a cycle; this visit stops after
    /// [`ParserLimits::max_nested_objects_count`] values and `MAX_FLATTEN_DEPTH` levels.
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
        self.charge_link_value()?;
        if *budget > self.limits.max_nested_objects_count {
            return Err(PdfError::LimitExceeded(format!(
                "flatten visits more values than the maximum ({})",
                self.limits.max_nested_objects_count
            )));
        }
        if depth > MAX_FLATTEN_DEPTH {
            return Err(PdfError::LimitExceeded(format!(
                "flatten nesting depth exceeds maximum ({MAX_FLATTEN_DEPTH})"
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
                for item in arr.iter() {
                    out.push(self.flatten_guarded(item, visited, depth + 1, budget)?);
                }
                Ok(PdfValue::Array(out.into()))
            }
            PdfValue::Stream(_) => Err(PdfError::Type(
                "stream object cannot be flattened to a direct object".to_owned(),
            )),
            other => Ok(other.clone()),
        }
    }

    // Only cache simple Flate page content. Each copy still counts toward decoded bytes.
    pub(crate) fn page_content(&self, source: &Resolved<'_>, stream: &PdfStream) -> Result<Vec<u8>> {
        let Resolved::Object(obj) = source else {
            return self.unfilter_stream(stream);
        };
        let id = obj.object_number;
        if let Some(data) = self.page_cache.borrow().get(&id) {
            let total = self.decoded_bytes.get().saturating_add(data.len() as u64);
            self.decoded_bytes.set(total);
            check_decoded_total(&total, &self.limits)?;
            return Ok(data.clone());
        }
        let before = self.decoded_bytes.get();
        let data = self.unfilter_stream(stream)?;
        if matches!(
            stream.dict.get("Filter").and_then(|v| v.as_name().ok()),
            Some("FlateDecode" | "Fl")
        ) && !stream.dict.contains_key("DecodeParms")
            && self.page_cache.borrow().len() < 4096
            && data.len() <= (8 << 20) - self.cached_bytes.get()
            && self.decoded_bytes.get() - before == data.len() as u64
        {
            self.cached_bytes.set(self.cached_bytes.get() + data.len());
            self.page_cache.borrow_mut().insert(id, data.clone());
        }
        Ok(data)
    }
    /// Decodes a [`PdfStream`] by applying the `/Filter` and `/DecodeParms` its dictionary names.
    pub fn unfilter_stream(&self, stream: &PdfStream) -> Result<Vec<u8>> {
        let mut decoded_bytes = self.decoded_bytes.get();
        let result = self.unfilter_stream_counted(stream, &mut decoded_bytes);
        self.decoded_bytes.set(decoded_bytes);
        result
    }

    fn unfilter_stream_counted(&self, stream: &PdfStream, decoded_bytes: &mut u64) -> Result<Vec<u8>> {
        // FPDI does not resolve /Filter and /DecodeParms: an indirect entry there is skipped.
        // A document that decoded more than it may decodes nothing more.
        check_decoded_total(decoded_bytes, &self.limits)?;
        decode_stream_filters_counted(
            stream.raw()?,
            &stream.dict,
            &self.limits,
            decoded_bytes,
            DecodeCost {
                scans: &self.stream_scans,
                input_bytes: self.data.len(),
                raw_read_before: stream.note_decode(),
            },
        )
    }
}

/// Takes the `N G obj` heads off a value and returns what they hold. Each head's number is
/// remembered, as PHP remembers it, so that meeting it again is a cycle.
fn unwrap_embedded<'v>(mut value: &'v PdfValue, visited: &mut HashSet<u32>) -> Result<&'v PdfValue> {
    while let PdfValue::IndirectObject(inner) = value {
        note_visited(visited, inner.object_number)?;
        value = &inner.value;
    }
    Ok(value)
}

fn note_visited(visited: &mut HashSet<u32>, object_number: u32) -> Result<()> {
    if !visited.insert(object_number) {
        return Err(PdfError::CycleDetected(format!(
            "indirect reference recursion detected ({object_number})"
        )));
    }
    Ok(())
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

/// The number a text stands for when PHP adds 0 to it: the number it starts with, as an integer
/// or a real; `None` when it starts with none, which makes PHP stop with a `TypeError`.
pub(crate) fn php_number_prefix(text: &[u8]) -> Option<f64> {
    let start = text
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B))?;
    let text = &text[start..];
    let end = text
        .iter()
        .position(|b| !matches!(b, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E'))
        .unwrap_or(text.len());
    // PHP stops at the first character that completes no number: "12abc" is 12 and "1e" is 1.
    (1..=end).rev().find_map(
        |len| match parse_pdf_number(std::str::from_utf8(&text[..len]).ok()?)? {
            PdfValue::Integer(n) => Some(n as f64),
            PdfValue::Real(v) => Some(v),
            _ => None,
        },
    )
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
