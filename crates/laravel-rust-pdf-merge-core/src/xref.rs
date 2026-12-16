//! Cross-reference table, cross-reference stream, and object stream parsing.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/CrossReference/*`,
//! and extended with PDF 1.5+ cross-reference streams (`/Type /XRef`) and compressed
//! object streams (`/Type /ObjStm`).

use std::collections::{HashMap, HashSet};

use crate::error::{PdfError, Result};
use crate::filters::decode_stream_filters;
use crate::limits::ParserLimits;
use crate::tokenizer::{SliceTokenizer, find_subslice, rfind_subslice};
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
    /// Resolved active entries: object_number -> XrefEntry.
    /// Earlier entries in the `/Prev` chain only fill slots not already defined by newer sections.
    pub(crate) entries: HashMap<u32, XrefEntry>,
    /// Effective file header offset applied to uncompressed byte offsets (may be reset to 0 if offsets are absolute).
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
    pub(crate) fn parse(data: &[u8], file_header_offset: usize, limits: &ParserLimits) -> Result<Self> {
        let start_offset = find_startxref(data, limits)?;
        let mut effective_header_offset = file_header_offset;

        let mut entries: HashMap<u32, XrefEntry> = HashMap::new();
        let mut free_objects: HashSet<u32> = HashSet::new();
        let mut visited_offsets: HashSet<usize> = HashSet::new();
        let mut primary_trailer: Option<PdfDictionary> = None;
        let mut section_count: usize = 0;
        let mut total_entries_seen: usize = 0;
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
            let section = match read_xref_section(data, target, limits, &mut total_entries_seen) {
                Ok(sec) => sec,
                Err(PdfError::CrossReference(_)) if effective_header_offset != 0 => {
                    effective_header_offset = 0;
                    read_xref_section(data, offset, limits, &mut total_entries_seen)?
                }
                Err(e) => return Err(e),
            };

            check_encryption(&section.trailer)?;

            // Merge entries (newer sections take precedence over older `/Prev` sections)
            for (obj_num, opt_entry) in section.entries {
                if entries.contains_key(&obj_num) || free_objects.contains(&obj_num) {
                    continue;
                }
                match opt_entry {
                    Some(entry) => {
                        entries.insert(obj_num, entry);
                    }
                    None => {
                        free_objects.insert(obj_num);
                    }
                }
            }

            // Follow hybrid `/XRefStm` if present on a traditional xref trailer
            if let Some(xref_stm_val) = section.trailer.get("XRefStm")
                && let Ok(stm_off) = xref_stm_val.as_i64()
                && let Ok(stm_off_usize) = usize::try_from(stm_off)
                && stm_off_usize > 0
            {
                if !visited_offsets.insert(stm_off_usize) {
                    return Err(PdfError::CycleDetected(
                        "cross-reference /XRefStm contains a cycle".to_owned(),
                    ));
                }
                let stm_target = stm_off_usize.saturating_add(effective_header_offset);
                let stm_section = read_xref_section(data, stm_target, limits, &mut total_entries_seen)?;
                check_encryption(&stm_section.trailer)?;
                for (obj_num, opt_entry) in stm_section.entries {
                    if entries.contains_key(&obj_num) || free_objects.contains(&obj_num) {
                        continue;
                    }
                    if let Some(entry) = opt_entry {
                        entries.insert(obj_num, entry);
                    }
                }
            }

            // Follow `/Prev`
            if let Some(prev_val) = section.trailer.get("Prev") {
                let prev_i64 = prev_val
                    .as_i64()
                    .map_err(|_| PdfError::CrossReference("invalid /Prev offset in trailer".to_owned()))?;
                if prev_i64 < 0 {
                    return Err(PdfError::CrossReference(format!(
                        "negative /Prev offset: {prev_i64}"
                    )));
                }
                let prev_usize = usize::try_from(prev_i64).map_err(|_| {
                    PdfError::CrossReference(format!("/Prev offset out of range: {prev_i64}"))
                })?;
                if prev_usize > 0 {
                    pending_offsets.push(prev_usize);
                }
            }

            if primary_trailer.is_none() {
                primary_trailer = Some(section.trailer);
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
    /// List of `(object_number, Some(entry) for in-use or None for free)`.
    entries: Vec<(u32, Option<XrefEntry>)>,
}

fn check_encryption(trailer: &PdfDictionary) -> Result<()> {
    if let Some(enc) = trailer.get("Encrypt")
        && !enc.is_null()
    {
        return Err(PdfError::Encrypted);
    }
    Ok(())
}

fn find_startxref(data: &[u8], limits: &ParserLimits) -> Result<usize> {
    let window_len = limits.trailer_search_length.min(data.len());
    let window_start = data.len() - window_len;
    let window = &data[window_start..];

    let (rel_pos, kw_len) = if let Some(p) = rfind_subslice(window, b"startxref") {
        (p, 9)
    } else if let Some(p) = rfind_subslice(window, b"startref") {
        // Matches FPDI recovery for corrupted PDFs writing `startref` instead of `startxref`
        (p, 8)
    } else {
        return Err(PdfError::CrossReference(
            "unable to find pointer to xref table (startxref)".to_owned(),
        ));
    };

    let mut tok = SliceTokenizer::new(data, window_start + rel_pos + kw_len);
    let mut vc = 0;
    let val = tok
        .read_value(limits, 0, &mut vc, &mut |_| Ok(None))?
        .ok_or_else(|| PdfError::CrossReference("invalid data after startxref keyword".to_owned()))?;
    let off = val
        .as_i64()
        .map_err(|_| PdfError::CrossReference("invalid numeric offset after startxref keyword".to_owned()))?;
    usize::try_from(off).map_err(|_| PdfError::CrossReference(format!("invalid startxref offset: {off}")))
}

fn read_xref_section(
    data: &[u8],
    offset: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
) -> Result<XrefSection> {
    if offset >= data.len() {
        return Err(PdfError::CrossReference(format!(
            "xref offset {offset} out of bounds (file length {})",
            data.len()
        )));
    }

    let mut tok = SliceTokenizer::new(data, offset);
    let mut vc = 0;
    let init = tok
        .read_value(limits, 0, &mut vc, &mut |dict| {
            // For xref streams, /Length is typically a direct integer
            match dict.get("Length") {
                Some(PdfValue::Integer(n)) if *n >= 0 => Ok(usize::try_from(*n).ok()),
                _ => Ok(None),
            }
        })?
        .ok_or_else(|| PdfError::CrossReference("unexpected EOF at cross-reference offset".to_owned()))?;

    match init {
        PdfValue::Token(ref kw) if kw == "xref" => {
            let after_xref = tok.pos();
            match read_fixed_xref_table(data, after_xref, limits, total_entries_seen) {
                Ok(sec) => Ok(sec),
                Err(PdfError::LimitExceeded(msg)) => Err(PdfError::LimitExceeded(msg)),
                Err(_) => read_line_xref_table(data, after_xref, limits, total_entries_seen),
            }
        }
        PdfValue::IndirectObject(obj) => {
            let stream = match obj.value {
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
            parse_xref_stream(&stream.dict, &stream.data, limits, total_entries_seen)
        }
        _ => Err(PdfError::CrossReference(
            "xref position points to an unexpected PDF object type".to_owned(),
        )),
    }
}

/// Parses a standard fixed 20-byte cross-reference table (`FixedReader` in PHP).
fn read_fixed_xref_table(
    data: &[u8],
    start_pos: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
) -> Result<XrefSection> {
    let mut tok = SliceTokenizer::new(data, start_pos);
    let mut subsections: Vec<(usize, u32, usize)> = Vec::new();
    let mut validity_checked = false;
    let mut trailer_pos = start_pos;

    while let Some(line_bytes) = tok.read_line() {
        let line = String::from_utf8_lossy(line_bytes);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("trailer") {
            // Rewind to the `trailer` keyword
            let line_start = tok.pos().saturating_sub(line_bytes.len() + 2);
            trailer_pos = find_subslice(&data[line_start.min(data.len())..], b"trailer")
                .map(|rel| line_start.min(data.len()) + rel)
                .unwrap_or(trailer_pos);
            break;
        }

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(PdfError::CrossReference(
                "unexpected subsection header in fixed xref table".to_owned(),
            ));
        }
        let start_obj: u32 = parts[0].parse().map_err(|_| {
            PdfError::CrossReference("invalid start object number in xref subsection".to_owned())
        })?;
        let count: usize = parts[1]
            .parse()
            .map_err(|_| PdfError::CrossReference("invalid entry count in xref subsection".to_owned()))?;

        *total_entries_seen = total_entries_seen.saturating_add(count);
        if *total_entries_seen > limits.max_xref_entries {
            return Err(PdfError::LimitExceeded(format!(
                "cross-reference entry count exceeds maximum ({})",
                limits.max_xref_entries
            )));
        }

        let entries_start = tok.pos();
        let bytes_needed = count
            .checked_mul(20)
            .ok_or_else(|| PdfError::CrossReference("xref subsection byte length overflow".to_owned()))?;
        let entries_end = entries_start
            .checked_add(bytes_needed)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| PdfError::CrossReference("fixed xref table truncated".to_owned()))?;

        if !validity_checked && count > 0 {
            // Verify strict 20-byte entry alignment (matching FixedReader::read)
            let entry0 = &data[entries_start..entries_start + 20];
            if entry0[10] != b' ' || entry0[16] != b' ' || !matches!(entry0[17], b'n' | b'f') {
                return Err(PdfError::CrossReference(
                    "xref entries do not match fixed 20-byte layout".to_owned(),
                ));
            }
            if !matches!(entry0[18], b' ' | b'\r' | b'\n') || !matches!(entry0[19], b'\r' | b'\n') {
                return Err(PdfError::CrossReference(
                    "xref entry line terminator invalid for fixed 20-byte layout".to_owned(),
                ));
            }
            validity_checked = true;
        }

        subsections.push((entries_start, start_obj, count));
        trailer_pos = entries_end;
        tok.set_pos(entries_end);
    }

    if subsections.is_empty() {
        return Err(PdfError::CrossReference(
            "no entries found in fixed cross-reference table".to_owned(),
        ));
    }

    // Repair faulty subsection shift (`1 N` where the first entry is free object 0, matching FixedReader::fixFaultySubSectionShift)
    if subsections.len() == 1 && subsections[0].1 == 1 && subsections[0].2 > 0 {
        let first_entry = &data[subsections[0].0..subsections[0].0 + 20];
        if first_entry[17] == b'f' {
            subsections[0].1 = 0;
        }
    }

    let mut entries = Vec::new();
    for (base, start_obj, count) in subsections {
        for i in 0..count {
            let line = &data[base + i * 20..base + (i + 1) * 20];
            let obj_num = start_obj
                .checked_add(
                    u32::try_from(i)
                        .map_err(|_| PdfError::CrossReference("object number overflow in xref".to_owned()))?,
                )
                .ok_or_else(|| PdfError::CrossReference("object number overflow in xref".to_owned()))?;
            if line[17] == b'f' {
                entries.push((obj_num, None));
            } else if line[17] == b'n' {
                let off_str = std::str::from_utf8(&line[0..10])
                    .map_err(|_| PdfError::CrossReference("non-UTF8 offset in xref entry".to_owned()))?;
                let gen_str = std::str::from_utf8(&line[11..16])
                    .map_err(|_| PdfError::CrossReference("non-UTF8 generation in xref entry".to_owned()))?;
                let off: usize = off_str
                    .trim()
                    .parse()
                    .map_err(|_| PdfError::CrossReference(format!("invalid xref offset '{off_str}'")))?;
                let gen_num: u16 = gen_str
                    .trim()
                    .parse()
                    .map_err(|_| PdfError::CrossReference(format!("invalid xref generation '{gen_str}'")))?;
                entries.push((
                    obj_num,
                    Some(XrefEntry::Uncompressed {
                        offset: off,
                        generation: gen_num,
                    }),
                ));
            } else {
                return Err(PdfError::CrossReference(
                    "invalid flag byte in fixed xref entry".to_owned(),
                ));
            }
        }
    }

    let trailer = parse_trailer_dict(data, trailer_pos, limits)?;
    Ok(XrefSection { trailer, entries })
}

/// Fallback line-based xref table reader for irregular line lengths (`LineReader` in PHP).
fn read_line_xref_table(
    data: &[u8],
    start_pos: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
) -> Result<XrefSection> {
    let remaining = &data[start_pos..];
    let rel_trailer = find_subslice(remaining, b"trailer").ok_or_else(|| {
        PdfError::CrossReference("unexpected end of cross-reference: 'trailer' keyword not found".to_owned())
    })?;
    let xref_text = String::from_utf8_lossy(&remaining[..rel_trailer]);
    let mut entries = Vec::new();
    let mut current_obj: u32 = 0;

    for raw_line in xref_text.split(['\r', '\n']) {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let pieces: Vec<&str> = line.split_whitespace().collect();
        match pieces.as_slice() {
            [start_s, _count_s] => {
                current_obj = start_s.parse().map_err(|_| {
                    PdfError::CrossReference(format!("invalid xref subsection start '{start_s}'"))
                })?;
            }
            [off_s, gen_s, flag] if *flag == "n" || *flag == "f" => {
                *total_entries_seen = total_entries_seen.saturating_add(1);
                if *total_entries_seen > limits.max_xref_entries {
                    return Err(PdfError::LimitExceeded(format!(
                        "cross-reference entry count exceeds maximum ({})",
                        limits.max_xref_entries
                    )));
                }
                if *flag == "n" {
                    let off: usize = off_s
                        .parse()
                        .map_err(|_| PdfError::CrossReference(format!("invalid xref offset '{off_s}'")))?;
                    let gen_num: u16 = gen_s.parse().map_err(|_| {
                        PdfError::CrossReference(format!("invalid xref generation '{gen_s}'"))
                    })?;
                    entries.push((
                        current_obj,
                        Some(XrefEntry::Uncompressed {
                            offset: off,
                            generation: gen_num,
                        }),
                    ));
                } else {
                    entries.push((current_obj, None));
                }
                current_obj = current_obj.checked_add(1).ok_or_else(|| {
                    PdfError::CrossReference("object number overflow in line xref".to_owned())
                })?;
            }
            _ => {
                return Err(PdfError::CrossReference(format!(
                    "unexpected data in line xref table: '{line}'"
                )));
            }
        }
    }

    let trailer = parse_trailer_dict(data, start_pos + rel_trailer, limits)?;
    Ok(XrefSection { trailer, entries })
}

fn parse_trailer_dict(data: &[u8], pos: usize, limits: &ParserLimits) -> Result<PdfDictionary> {
    let mut tok = SliceTokenizer::new(data, pos);
    let mut vc = 0;
    let kw = tok
        .next_token()
        .ok_or_else(|| PdfError::CrossReference("unexpected EOF before trailer keyword".to_owned()))?;
    if kw != "trailer" {
        return Err(PdfError::CrossReference(format!(
            "expected 'trailer' keyword, got '{kw}'"
        )));
    }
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
fn parse_xref_stream(
    dict: &PdfDictionary,
    raw_stream: &[u8],
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
) -> Result<XrefSection> {
    let decoded = decode_stream_filters(raw_stream, dict, limits)?;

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

    let size_i64 = dict
        .get("Size")
        .ok_or_else(|| PdfError::CrossReference("missing /Size in xref stream".to_owned()))?
        .as_i64()?;
    let size = usize::try_from(size_i64)
        .map_err(|_| PdfError::CrossReference(format!("invalid /Size {size_i64}")))?;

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
        vec![(0, size)]
    };

    let mut entries = Vec::new();
    let mut cursor: usize = 0;

    for (start_obj, count) in index_pairs {
        *total_entries_seen = total_entries_seen.saturating_add(count);
        if *total_entries_seen > limits.max_xref_entries {
            return Err(PdfError::LimitExceeded(format!(
                "cross-reference stream entries exceed maximum ({})",
                limits.max_xref_entries
            )));
        }

        for i in 0..count {
            if cursor + row_size > decoded.len() {
                return Err(PdfError::CrossReference(
                    "xref stream data truncated before end of /Index".to_owned(),
                ));
            }
            let obj_num = start_obj
                .checked_add(u32::try_from(i).map_err(|_| {
                    PdfError::CrossReference("object number overflow in xref stream".to_owned())
                })?)
                .ok_or_else(|| {
                    PdfError::CrossReference("object number overflow in xref stream".to_owned())
                })?;

            let f1 = if w[0] == 0 {
                1u64
            } else {
                read_be_uint(&decoded[cursor..cursor + w[0]])
            };
            cursor += w[0];
            let f2 = read_be_uint(&decoded[cursor..cursor + w[1]]);
            cursor += w[1];
            let f3 = read_be_uint(&decoded[cursor..cursor + w[2]]);
            cursor += w[2];

            match f1 {
                0 => entries.push((obj_num, None)),
                1 => {
                    let offset = usize::try_from(f2)
                        .map_err(|_| PdfError::CrossReference("xref stream offset overflow".to_owned()))?;
                    let generation = u16::try_from(f3).unwrap_or(0);
                    entries.push((obj_num, Some(XrefEntry::Uncompressed { offset, generation })));
                }
                2 => {
                    let object_stream = u32::try_from(f2).map_err(|_| {
                        PdfError::CrossReference("xref object stream number overflow".to_owned())
                    })?;
                    let index = u32::try_from(f3).map_err(|_| {
                        PdfError::CrossReference("xref object stream index overflow".to_owned())
                    })?;
                    entries.push((obj_num, Some(XrefEntry::Compressed { object_stream, index })));
                }
                _ => {
                    // Per PDF 32000-1 7.5.8.3, unknown entry types are treated as null/free
                    entries.push((obj_num, None));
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
