//! Cross-reference table, cross-reference stream, and object stream parsing.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/CrossReference/*`,
//! and extended with PDF 1.5+ cross-reference streams (`/Type /XRef`) and compressed
//! object streams (`/Type /ObjStm`).

use std::collections::{HashMap, HashSet};

use crate::error::{PdfError, Result};
use crate::filters::decode_stream_filters_counted;
use crate::limits::ParserLimits;
use crate::parser::php_int_prefix;
use crate::tokenizer::{SliceTokenizer, StreamScanMemo, find_subslice, rfind_subslice};
use crate::types::{PdfDictionary, PdfValue};

/// Location of an indirect object recorded in a cross-reference table or stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrefEntry {
    /// Uncompressed indirect object at a byte offset in the file (relative to `file_header_offset`).
    Uncompressed {
        /// Byte offset from file start (or header start).
        offset: usize,
        /// Generation number.
        generation: u16,
    },
    /// Compressed indirect object stored inside a PDF 1.5+ `/Type /ObjStm` object stream.
    Compressed {
        /// Object number of the containing `/ObjStm`.
        object_stream: u32,
        /// Zero-based index inside the containing `/ObjStm`.
        index: u32,
    },
}

/// Parsed cross-reference index across all incremental sections (`CrossReference` in PHP).
#[derive(Debug, Clone)]
pub struct CrossReference {
    /// Primary (most recent) trailer dictionary.
    pub(crate) trailer: PdfDictionary,
    /// Number of cross-reference sections read (`CrossReference::getReaders` count).
    pub(crate) section_count: usize,
    /// Resolved entries: object_number -> XrefEntry. A section's entries only fill object numbers
    /// that no newer section defined; a free entry hides nothing, as in PHP.
    pub(crate) entries: HashMap<u32, XrefEntry>,
    /// Effective file header offset applied to uncompressed byte offsets (0 once the offsets turned
    /// out to be absolute).
    pub(crate) effective_header_offset: usize,
}

impl CrossReference {
    /// Returns the primary trailer dictionary (`CrossReference::getTrailer` in PHP).
    #[must_use]
    pub fn trailer(&self) -> &PdfDictionary {
        &self.trailer
    }

    /// Returns the `/Size` entry from the trailer dictionary (`CrossReference::getSize` in PHP).
    pub fn size(&self) -> Result<usize> {
        let size = self
            .trailer
            .get("Size")
            .ok_or_else(|| PdfError::CrossReference("missing /Size in trailer".to_owned()))?
            .as_i64()?;
        usize::try_from(size).map_err(|_| PdfError::CrossReference(format!("invalid /Size value: {size}")))
    }

    /// Returns the number of cross-reference sections loaded (`count($xref->getReaders())` in PHP).
    #[must_use]
    pub const fn section_count(&self) -> usize {
        self.section_count
    }

    /// Looks up the [`XrefEntry`] for an object number.
    #[must_use]
    pub fn get_entry(&self, object_number: u32) -> Option<XrefEntry> {
        self.entries.get(&object_number).copied()
    }

    /// Returns the uncompressed byte offset for an object number if present (`CrossReference::getOffsetFor` in PHP).
    #[must_use]
    pub fn get_offset_for(&self, object_number: u32) -> Option<usize> {
        match self.entries.get(&object_number) {
            Some(XrefEntry::Uncompressed { offset, .. }) => Some(*offset),
            _ => None,
        }
    }

    /// Parses the cross-reference chain starting from `startxref` near the end of `data`.
    pub(crate) fn parse(
        data: &[u8],
        file_header_offset: usize,
        limits: &ParserLimits,
        scans: &StreamScanMemo,
        decoded_bytes: &mut u64,
    ) -> Result<Self> {
        let start_offset = find_startxref(data, limits, scans)?;
        let mut effective_header_offset = file_header_offset;

        let mut entries: HashMap<u32, XrefEntry> = HashMap::new();
        let mut visited_offsets: HashSet<usize> = HashSet::new();
        let mut read_xref_streams: HashSet<usize> = HashSet::new();
        let mut primary_trailer: Option<PdfDictionary> = None;
        let mut section_count: usize = 0;
        let mut total_entries_seen: usize = 0;
        // Start and result of the last search for a table's "trailer" keyword.
        let mut trailer_scan: Option<(usize, Option<usize>)> = None;
        let mut pending_offsets: Vec<usize> = vec![start_offset];

        while let Some(offset) = pending_offsets.pop() {
            if offset == 0 {
                continue;
            }
            if !visited_offsets.insert(offset) {
                return Err(PdfError::CycleDetected(
                    "cross-reference /Prev chain contains a cycle".to_owned(),
                ));
            }
            section_count += 1;
            if section_count > limits.max_xref_chain_depth {
                return Err(PdfError::LimitExceeded(format!(
                    "cross-reference chain depth exceeds maximum ({})",
                    limits.max_xref_chain_depth
                )));
            }

            let target = offset.saturating_add(effective_header_offset);
            let section = match read_xref_section(
                data,
                target,
                limits,
                &mut total_entries_seen,
                scans,
                decoded_bytes,
                &mut trailer_scan,
            ) {
                Ok(section) => section,
                // FPDI retries with the offsets read as absolute when the first read fails and
                // the header does not start at byte 0.
                Err(PdfError::CrossReference(_)) if effective_header_offset != 0 => {
                    effective_header_offset = 0;
                    read_xref_section(
                        data,
                        offset,
                        limits,
                        &mut total_entries_seen,
                        scans,
                        decoded_bytes,
                        &mut trailer_scan,
                    )?
                }
                Err(e) => return Err(e),
            };

            check_encryption(&section.trailer)?;
            merge_entries(&mut entries, section.entries);
            if primary_trailer.is_none() {
                primary_trailer = Some(section.trailer.clone());
            }

            // A hybrid-reference file names a cross-reference stream in /XRefStm.
            if let Some(stm_offset) = section
                .trailer
                .get("XRefStm")
                .and_then(|v| v.as_i64().ok())
                .filter(|&offset| offset > 0)
            {
                let stm_offset = stm_offset as usize;
                // Each stream is read once, whatever it points at.
                if read_xref_streams.insert(stm_offset) {
                    let stm_target = stm_offset.saturating_add(effective_header_offset);
                    match read_xref_section(
                        data,
                        stm_target,
                        limits,
                        &mut total_entries_seen,
                        scans,
                        decoded_bytes,
                        &mut None,
                    ) {
                        Ok(stm_section) => {
                            check_encryption(&stm_section.trailer)?;
                            merge_entries(&mut entries, stm_section.entries);
                        }
                        Err(PdfError::Encrypted) => return Err(PdfError::Encrypted),
                        // FPDI ignores /XRefStm altogether: a stream that cannot be read adds nothing.
                        Err(_) => {}
                    }
                }
            }

            // Follow /Prev
            if let Some(prev_val) = section.trailer.get("Prev") {
                let prev_i64 = prev_val
                    .as_i64()
                    .map_err(|_| PdfError::CrossReference("invalid /Prev offset in trailer".to_owned()))?;
                if prev_i64 < 0 {
                    return Err(PdfError::CrossReference(format!(
                        "negative /Prev offset: {prev_i64}"
                    )));
                }
                if let Ok(prev_usize) = usize::try_from(prev_i64)
                    && prev_usize > 0
                {
                    pending_offsets.push(prev_usize);
                }
            }
        }

        let trailer =
            primary_trailer.ok_or_else(|| PdfError::CrossReference("no cross-reference found".to_owned()))?;

        Ok(Self {
            trailer,
            section_count,
            entries,
            effective_header_offset,
        })
    }
}

struct XrefSection {
    trailer: PdfDictionary,
    /// List of `(object_number, entry)` for the in-use entries.
    entries: Vec<(u32, XrefEntry)>,
}

/// Adds a section's entries: an object number keeps what a newer section gave it.
fn merge_entries(entries: &mut HashMap<u32, XrefEntry>, section: Vec<(u32, XrefEntry)>) {
    for (obj_num, entry) in section {
        entries.entry(obj_num).or_insert(entry);
    }
}

fn check_encryption(trailer: &PdfDictionary) -> Result<()> {
    if let Some(enc) = trailer.get("Encrypt")
        && !enc.is_null()
    {
        return Err(PdfError::Encrypted);
    }
    Ok(())
}

fn find_startxref(data: &[u8], limits: &ParserLimits, scans: &StreamScanMemo) -> Result<usize> {
    let window_len = limits.trailer_search_length.min(data.len());
    let window_start = data.len() - window_len;
    let window = &data[window_start..];

    let (rel_pos, kw_len) = if let Some(p) = rfind_subslice(window, b"startxref") {
        (p, 9)
    } else if let Some(p) = rfind_subslice(window, b"startref") {
        // FPDI also accepts the "startref" typo
        (p, 8)
    } else {
        return Err(PdfError::CrossReference(
            "unable to find pointer to xref table (startxref)".to_owned(),
        ));
    };

    let mut tok = SliceTokenizer::new(data, window_start + rel_pos + kw_len, scans);
    let mut vc = 0;
    let val = tok
        .read_value(limits, 0, &mut vc, &mut |_| Ok(None))?
        .ok_or_else(|| PdfError::CrossReference("invalid data after startxref keyword".to_owned()))?;
    let off = val
        .as_i64()
        .map_err(|_| PdfError::CrossReference("invalid numeric offset after startxref keyword".to_owned()))?;
    usize::try_from(off).map_err(|_| PdfError::CrossReference(format!("invalid startxref offset: {off}")))
}

#[allow(clippy::too_many_arguments)]
fn read_xref_section(
    data: &[u8],
    offset: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
    scans: &StreamScanMemo,
    decoded_bytes: &mut u64,
    trailer_scan: &mut Option<(usize, Option<usize>)>,
) -> Result<XrefSection> {
    if offset >= data.len() {
        return Err(PdfError::CrossReference(format!(
            "xref offset {offset} out of bounds (file length {})",
            data.len()
        )));
    }

    let mut tok = SliceTokenizer::new(data, offset, scans);
    let mut vc = 0;
    let init = tok
        .read_value(limits, 0, &mut vc, &mut |dict| {
            // The /Length of a cross-reference stream is a direct integer.
            match dict.get("Length") {
                Some(PdfValue::Integer(n)) if *n >= 0 => Ok(usize::try_from(*n).ok()),
                _ => Ok(None),
            }
        })?
        .ok_or_else(|| PdfError::CrossReference("unexpected EOF at cross-reference offset".to_owned()))?;

    match &init {
        PdfValue::Token(kw) if kw.as_str() == "xref" => {
            let after_xref = tok.pos();
            // FPDI falls back to reading the table line by line when the fixed 20-byte layout fails.
            match read_fixed_xref_table(data, after_xref, limits, total_entries_seen, scans) {
                Ok(section) => Ok(section),
                Err(PdfError::LimitExceeded(msg)) => Err(PdfError::LimitExceeded(msg)),
                Err(_) => read_line_xref_table(data, after_xref, limits, total_entries_seen, trailer_scan),
            }
        }
        PdfValue::IndirectObject(obj) => {
            let stream = match &obj.value {
                PdfValue::Stream(s) => s,
                _ => {
                    return Err(PdfError::CrossReference(
                        "invalid object type at xref offset".to_owned(),
                    ));
                }
            };
            let is_xref = matches!(stream.dict.get("Type"), Some(PdfValue::Name(n)) if n == "XRef");
            if !is_xref {
                return Err(PdfError::CrossReference(
                    "xref position does not point to /Type /XRef stream".to_owned(),
                ));
            }
            check_encryption(&stream.dict)?;
            parse_xref_stream(
                &stream.dict,
                &stream.data,
                limits,
                total_entries_seen,
                decoded_bytes,
            )
        }
        _ => Err(PdfError::CrossReference(
            "xref position points to an unexpected PDF object type".to_owned(),
        )),
    }
}

/// The first of two integers in a line, as `sscanf($line, '%d %d')` reads them.
fn sscanf_two_ints(line: &[u8]) -> Option<(i64, i64)> {
    let mut at = 0;
    let first = sscanf_int(line, &mut at)?;
    while matches!(line.get(at), Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)) {
        at += 1;
    }
    let second = sscanf_int(line, &mut at)?;
    Some((first, second))
}

fn sscanf_int(line: &[u8], at: &mut usize) -> Option<i64> {
    while matches!(line.get(*at), Some(b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)) {
        *at += 1;
    }
    let negative = matches!(line.get(*at), Some(b'-'));
    if matches!(line.get(*at), Some(b'+' | b'-')) {
        *at += 1;
    }
    let start = *at;
    let mut value: i64 = 0;
    while let Some(&digit) = line.get(*at).filter(|b| b.is_ascii_digit()) {
        value = value.wrapping_mul(10).wrapping_add(i64::from(digit - b'0'));
        *at += 1;
    }
    if *at == start {
        return None;
    }
    Some(if negative { -value } else { value })
}

/// Reads the table of a `xref` keyword laid out in fixed 20-byte entries (`FixedReader` in PHP).
///
/// The subsection headers say how many entries follow. PHP reads the entries lazily, when an
/// object is looked up, so a count larger than the table costs it nothing; here the entries that
/// exist in the document are read at once and the count is only an upper bound.
fn read_fixed_xref_table(
    data: &[u8],
    start_pos: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
    scans: &StreamScanMemo,
) -> Result<XrefSection> {
    let mut tok = SliceTokenizer::new(data, start_pos, scans);
    let mut subsections: Vec<(usize, i64, i64)> = Vec::new();
    let mut trailer_pos = start_pos;
    let mut last_line_start = start_pos;

    while let Some(line) = tok.read_line_max(20) {
        if find_subslice(line, b"trailer").is_some() {
            tok.set_pos(last_line_start);
            trailer_pos = last_line_start;
            break;
        }
        // Lines that are not a subsection header are skipped.
        let Some((start_object, entry_count)) = sscanf_two_ints(line) else {
            continue;
        };
        if start_object < 0 || entry_count < 0 {
            return Err(PdfError::CrossReference(
                "invalid object number or entry count in xref subsection".to_owned(),
            ));
        }
        let entries_pos = tok.pos();
        subsections.push((entries_pos, start_object, entry_count));
        last_line_start = entries_pos.saturating_add((entry_count as usize).saturating_mul(20));
        tok.set_pos(last_line_start);
    }

    if subsections.is_empty() {
        return Err(PdfError::CrossReference(
            "no entries found in fixed cross-reference table".to_owned(),
        ));
    }

    // Repair a faulty subsection shift (`1 N` where the first entry is the free object 0),
    // as FixedReader::fixFaultySubSectionShift does.
    if subsections.len() == 1 && subsections[0].1 == 1 && subsections[0].2 > 0 {
        let (base, _, _) = subsections[0];
        if let Some(entry) = data.get(base..base + 20)
            && entry[17] == b'f'
        {
            subsections[0].1 = 0;
        }
    }

    let mut entries = Vec::new();
    for (base, start_object, entry_count) in subsections {
        for i in 0..entry_count {
            let at = (base as u64).saturating_add((i as u64) * 20);
            let Ok(at) = usize::try_from(at) else { break };
            let Some(line) = data.get(at..at + 20) else { break };
            *total_entries_seen = total_entries_seen.saturating_add(1);
            if *total_entries_seen > limits.max_xref_entries {
                return Err(PdfError::LimitExceeded(format!(
                    "cross-reference entry count exceeds maximum ({})",
                    limits.max_xref_entries
                )));
            }
            // PHP treats every entry as in use unless its flag byte is "f".
            if line[17] == b'f' {
                continue;
            }
            let Some(obj_num) = start_object.checked_add(i).and_then(|n| u32::try_from(n).ok()) else {
                continue;
            };
            let offset_text = String::from_utf8_lossy(&line[0..10]).into_owned();
            let generation_text = String::from_utf8_lossy(&line[11..16]).into_owned();
            let offset = usize::try_from(php_int_prefix(&offset_text)).unwrap_or(0);
            let generation = u16::try_from(php_int_prefix(&generation_text)).unwrap_or(0);
            entries.push((obj_num, XrefEntry::Uncompressed { offset, generation }));
        }
    }

    let trailer = parse_trailer_dict(data, trailer_pos, limits, scans)?;
    Ok(XrefSection { trailer, entries })
}

/// Reads a `xref` table line by line, for tables whose lines are not 20 bytes long (`LineReader` in PHP).
fn read_line_xref_table(
    data: &[u8],
    start_pos: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
    trailer_scan: &mut Option<(usize, Option<usize>)>,
) -> Result<XrefSection> {
    // The table ends at the next "trailer" keyword, wherever it is. A search covers everything
    // from its start on, so a later one that starts later needs no scan (see StreamScanMemo).
    let rel_trailer = match *trailer_scan {
        Some((scanned_from, found)) if start_pos >= scanned_from => found,
        _ => {
            let found = find_subslice(&data[start_pos..], b"trailer").map(|at| start_pos + at);
            *trailer_scan = Some((start_pos, found));
            found
        }
    }
    .ok_or_else(|| {
        PdfError::CrossReference("unexpected end of cross-reference: 'trailer' keyword not found".to_owned())
    })?;

    let xref_text = &data[start_pos..rel_trailer];
    let mut current_obj: i64 = 0;
    let mut entries = Vec::new();

    for line in split_lines(xref_text) {
        let line = php_trim(line);
        if line.is_empty() {
            continue;
        }
        let pieces: Vec<&[u8]> = line.split(|&b| b == b' ').collect();
        let text = |piece: &[u8]| String::from_utf8_lossy(piece).into_owned();
        match pieces.as_slice() {
            // A subsection header: only its first number matters.
            [first, _] => current_obj = php_int_prefix(&text(first)),
            [first, second, flag] if *flag == b"n" => {
                *total_entries_seen = total_entries_seen.saturating_add(1);
                if *total_entries_seen > limits.max_xref_entries {
                    return Err(PdfError::LimitExceeded(format!(
                        "cross-reference entry count exceeds maximum ({})",
                        limits.max_xref_entries
                    )));
                }
                let offset = php_int_prefix(&text(first));
                let generation = php_int_prefix(&text(second));
                if let (Ok(obj_num), Ok(offset)) = (u32::try_from(current_obj), usize::try_from(offset)) {
                    entries.push((
                        obj_num,
                        XrefEntry::Uncompressed {
                            offset,
                            generation: u16::try_from(generation).unwrap_or(0),
                        },
                    ));
                }
                current_obj = current_obj.saturating_add(1);
            }
            [_, _, flag] if *flag == b"f" => current_obj = current_obj.saturating_add(1),
            _ => {
                return Err(PdfError::CrossReference(format!(
                    "unexpected data in xref table: '{}'",
                    String::from_utf8_lossy(line)
                )));
            }
        }
    }

    let trailer = parse_trailer_dict(data, rel_trailer, limits, &StreamScanMemo::default())?;
    Ok(XrefSection { trailer, entries })
}

/// Splits on CRLF, LF and CR, dropping empty lines.
fn split_lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'\r' => {
                lines.push(&text[start..i]);
                i += usize::from(text.get(i + 1) == Some(&b'\n')) + 1;
                start = i;
            }
            b'\n' => {
                lines.push(&text[start..i]);
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    lines.push(&text[start..]);
    lines.into_iter().filter(|line| !line.is_empty())
}

/// PHP's `trim()`.
fn php_trim(bytes: &[u8]) -> &[u8] {
    let trimmed = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x00 | 0x0B);
    let start = bytes.iter().position(|&b| !trimmed(b)).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !trimmed(b))
        .map_or(start, |at| at + 1);
    &bytes[start..end.max(start)]
}

fn parse_trailer_dict(
    data: &[u8],
    pos: usize,
    limits: &ParserLimits,
    scans: &StreamScanMemo,
) -> Result<PdfDictionary> {
    let mut tok = SliceTokenizer::new(data, pos, scans);
    let kw = tok
        .next_token()
        .ok_or_else(|| PdfError::CrossReference("unexpected EOF before trailer keyword".to_owned()))?;
    if kw != "trailer" {
        return Err(PdfError::CrossReference(format!(
            "expected 'trailer' keyword, got '{kw}'"
        )));
    }
    let mut vc = 0;
    let val = tok
        .read_value(limits, 0, &mut vc, &mut |_| Ok(None))?
        .ok_or_else(|| PdfError::CrossReference("unexpected EOF reading trailer dictionary".to_owned()))?;
    match val {
        PdfValue::Dictionary(d) => Ok(d),
        _ => Err(PdfError::CrossReference(
            "trailer must be a dictionary".to_owned(),
        )),
    }
}

/// Parses a PDF 1.5+ `/Type /XRef` cross-reference stream.
///
/// `/Size` and the counts in `/Index` are upper bounds: the entries stop where the data does.
fn parse_xref_stream(
    dict: &PdfDictionary,
    raw_stream: &[u8],
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
    decoded_bytes: &mut u64,
) -> Result<XrefSection> {
    let decoded = decode_stream_filters_counted(raw_stream, dict, limits, decoded_bytes)?;

    let w_arr = dict
        .get("W")
        .ok_or_else(|| PdfError::CrossReference("missing /W array in xref stream".to_owned()))?
        .as_array()?;
    if w_arr.len() != 3 {
        return Err(PdfError::CrossReference(
            "/W array in xref stream must have exactly 3 entries".to_owned(),
        ));
    }
    let mut w = [0usize; 3];
    for (i, item) in w_arr.iter().enumerate() {
        let v = item.as_i64()?;
        if !(0..=8).contains(&v) {
            return Err(PdfError::CrossReference(format!(
                "invalid /W field width {v} in xref stream"
            )));
        }
        w[i] = v as usize;
    }
    let row_size = w[0] + w[1] + w[2];
    if row_size == 0 {
        return Err(PdfError::CrossReference(
            "xref stream /W widths sum to zero".to_owned(),
        ));
    }

    let index_pairs: Vec<(u32, usize)> = if let Some(index_val) = dict.get("Index") {
        let arr = index_val.as_array()?;
        if arr.len() % 2 != 0 {
            return Err(PdfError::CrossReference(
                "/Index array in xref stream must have an even number of integers".to_owned(),
            ));
        }
        let mut pairs = Vec::with_capacity(arr.len() / 2);
        for chunk in arr.as_chunks::<2>().0 {
            let start = u32::try_from(chunk[0].as_i64()?)
                .map_err(|_| PdfError::CrossReference("invalid /Index start in xref stream".to_owned()))?;
            let count = usize::try_from(chunk[1].as_i64()?)
                .map_err(|_| PdfError::CrossReference("invalid /Index count in xref stream".to_owned()))?;
            pairs.push((start, count));
        }
        pairs
    } else {
        // Without /Index the stream describes objects 0 to /Size - 1.
        let declared = usize::try_from(
            dict.get("Size")
                .ok_or_else(|| PdfError::CrossReference("missing /Size in xref stream".to_owned()))?
                .as_i64()?,
        )
        .map_err(|_| PdfError::CrossReference("invalid /Size in xref stream".to_owned()))?;
        vec![(0, declared)]
    };

    let mut entries = Vec::new();
    let mut cursor: usize = 0;

    for (start_obj, count) in index_pairs {
        for i in 0..count {
            let Some(row) = decoded.get(cursor..cursor + row_size) else {
                return Err(PdfError::CrossReference(
                    "xref stream data truncated before end of /Index".to_owned(),
                ));
            };
            cursor += row_size;
            *total_entries_seen = total_entries_seen.saturating_add(1);
            if *total_entries_seen > limits.max_xref_entries {
                return Err(PdfError::LimitExceeded(format!(
                    "cross-reference entry count exceeds maximum ({})",
                    limits.max_xref_entries
                )));
            }
            let Some(obj_num) = start_obj.checked_add(u32::try_from(i).unwrap_or(u32::MAX)) else {
                continue;
            };

            let f1 = if w[0] == 0 { 1 } else { read_be_uint(&row[..w[0]]) };
            let f2 = read_be_uint(&row[w[0]..w[0] + w[1]]);
            let f3 = read_be_uint(&row[w[0] + w[1]..]);

            match f1 {
                0 => {}
                1 => {
                    let Ok(offset) = usize::try_from(f2) else { continue };
                    entries.push((
                        obj_num,
                        XrefEntry::Uncompressed {
                            offset,
                            generation: u16::try_from(f3).unwrap_or(0),
                        },
                    ));
                }
                2 => {
                    let (Ok(object_stream), Ok(index)) = (u32::try_from(f2), u32::try_from(f3)) else {
                        continue;
                    };
                    entries.push((obj_num, XrefEntry::Compressed { object_stream, index }));
                }
                _ => {
                    // Per PDF 32000-1 7.5.8.3, unknown entry types are treated as null/free
                }
            }
        }
    }

    Ok(XrefSection {
        trailer: dict.clone(),
        entries,
    })
}

fn read_be_uint(bytes: &[u8]) -> u64 {
    let mut acc: u64 = 0;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}
