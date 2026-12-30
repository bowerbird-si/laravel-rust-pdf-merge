//! Cross-reference table, cross-reference stream, and object stream parsing.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/CrossReference/*`,
//! and extended with PDF 1.5+ cross-reference streams (`/Type /XRef`) and compressed
//! object streams (`/Type /ObjStm`).

use std::collections::{HashMap, HashSet};

use crate::error::{PdfError, Result};
use crate::filters::{DecodeCost, decode_stream_filters_counted};
use crate::limits::ParserLimits;
use crate::parser::{php_int_prefix, php_number_prefix};
use crate::tokenizer::{SliceTokenizer, StreamScanMemo, check_bytes_covered, find_subslice, rfind_subslice};
use crate::types::{PdfDictionary, PdfStream, PdfValue};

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

/// One cross-reference section as its reader found it.
struct XrefSection {
    trailer: PdfDictionary,
    entries: Vec<(u32, XrefEntry)>,
    /// The subsections of a table read in the fixed layout, as `(position, first object, count)`.
    /// Its entries are decoded once it is known whether the section is the last one read, because
    /// only then does PHP shift a faulty subsection header (`FixedReader::fixFaultySubSectionShift`).
    fixed: Option<Vec<(usize, i64, i64)>>,
}

/// Why a cross-reference could not be read: PHP reads a section again with absolute offsets when
/// the file header does not start at byte 0 and the failure has the code `INVALID_DATA`.
enum XrefFailure {
    InvalidData(PdfError),
    Other(PdfError),
}

type XrefResult<T> = std::result::Result<T, XrefFailure>;

impl From<XrefFailure> for PdfError {
    fn from(failure: XrefFailure) -> Self {
        match failure {
            XrefFailure::InvalidData(error) | XrefFailure::Other(error) => error,
        }
    }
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

    /// Active cross-reference numbers in unspecified order. An incremental writer
    /// can inspect these objects for references before assigning new numbers.
    /// Corresponds to the entries of FPDI's CrossReference.
    pub fn object_numbers(&self) -> impl Iterator<Item = u32> + '_ {
        self.entries.keys().copied()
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
        let start_offset = find_startxref(data, limits, scans).map_err(PdfError::from)?;
        let mut effective_header_offset = file_header_offset;

        let mut visited_offsets: HashSet<usize> = HashSet::new();
        let mut read_xref_streams: HashSet<usize> = HashSet::new();
        let mut sections: Vec<XrefSection> = Vec::new();
        let mut hybrid_entries: Vec<(u32, XrefEntry)> = Vec::new();
        let mut total_entries_seen: usize = 0;
        // Start and result of the last search of a table for its "trailer" keyword.
        let mut trailer_scan: Option<(usize, Option<usize>)> = None;
        let mut offset = Some(start_offset);

        while let Some(section_offset) = offset {
            // By comparing unsafely, PHP ignores faulty references to byte offset 0.
            if section_offset == 0 {
                break;
            }
            if !visited_offsets.insert(section_offset) {
                return Err(PdfError::CycleDetected(
                    "cross-references include a cyclic structure".to_owned(),
                ));
            }

            let mut read = |header_offset: usize, trailer_scan: &mut Option<(usize, Option<usize>)>| {
                read_xref_section(
                    data,
                    section_offset.saturating_add(header_offset),
                    limits,
                    &mut total_entries_seen,
                    scans,
                    decoded_bytes,
                    trailer_scan,
                )
            };
            let section = match read(effective_header_offset, &mut trailer_scan) {
                Ok(section) => section,
                // Sometimes the file header offset is part of the byte offsets, so let's retry by
                // resetting it to zero.
                Err(XrefFailure::InvalidData(_)) if effective_header_offset != 0 => {
                    effective_header_offset = 0;
                    read(0, &mut trailer_scan).map_err(PdfError::from)?
                }
                Err(failure) => return Err(failure.into()),
            };
            check_bytes_covered(scans.covered(), data.len(), *decoded_bytes)?;

            check_encryption(&section.trailer)?;

            // A hybrid-reference file names a cross-reference stream in /XRefStm. FPDI ignores
            // that entry altogether: a stream that cannot be read, or is encrypted, adds nothing.
            // Each stream is read once, whatever it points at. What reading it covered counts,
            // and a limit is the error of the document.
            if let Some(stm_offset) = section
                .trailer
                .get("XRefStm")
                .and_then(|value| xref_position(value, data.len()).ok().flatten())
                && let Some(start) = stm_offset
                    .checked_add(effective_header_offset)
                    .filter(|&n| n < data.len())
                && let position = SliceTokenizer::new(data, start, scans).xref_start()
                && {
                    scans.cover(position - start);
                    check_bytes_covered(scans.covered(), data.len(), *decoded_bytes)?;
                    read_xref_streams.insert(position)
                }
            {
                let stm_section = read_xref_section(
                    data,
                    position,
                    limits,
                    &mut total_entries_seen,
                    scans,
                    decoded_bytes,
                    &mut None,
                );
                check_bytes_covered(scans.covered(), data.len(), *decoded_bytes)?;
                match stm_section {
                    Ok(stm_section) => {
                        hybrid_entries.extend(stm_section.entries.iter().rev().cloned());
                    }
                    Err(failure) => {
                        let error = PdfError::from(failure);
                        if matches!(error, PdfError::LimitExceeded(_)) {
                            return Err(error);
                        }
                    }
                }
            }

            offset = match section.trailer.get("Prev") {
                Some(value) => xref_position(value, data.len())?,
                None => None,
            };
            sections.push(section);
        }

        // Decode the tables read in the fixed layout. PHP shifts a faulty subsection header of
        // the last table only.
        let last = sections.len().checked_sub(1);
        for (index, section) in sections.iter_mut().enumerate() {
            let Some(subsections) = section.fixed.take() else {
                continue;
            };
            let mut subsections = subsections;
            if Some(index) == last
                && let [(base, start_object, _)] = subsections[..]
                && start_object == 1
                && subsection_entry_is_free(data, base)
            {
                subsections[0].1 = 0;
            }
            section.entries =
                fixed_table_entries(data, &subsections, limits, &mut total_entries_seen, scans)?;
        }
        check_bytes_covered(scans.covered(), data.len(), *decoded_bytes)?;

        // Within a section a later entry for an object wins; a section comes before the hybrid
        // stream it names.
        let mut entries: HashMap<u32, XrefEntry> = HashMap::new();
        let all_entries = sections
            .iter()
            .flat_map(|section| section.entries.iter().rev())
            .chain(hybrid_entries.iter());
        for (obj_num, entry) in all_entries {
            entries.entry(*obj_num).or_insert(*entry);
        }

        let trailer = sections
            .first()
            .map(|section| section.trailer.clone())
            .ok_or_else(|| PdfError::CrossReference("no cross-reference found".to_owned()))?;

        Ok(Self {
            trailer,
            section_count: sections.len(),
            entries,
            effective_header_offset,
        })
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

/// The byte position a trailer entry such as `/Prev` names, as PHP passes it to `StreamReader::reset`:
/// a number, truncated toward zero, and counted from the end of the document when it is negative.
/// `None` is a reference to byte 0, which ends a `/Prev` chain.
///
/// PHP adds the header offset to the entry's value first. A boolean counts as 0 or 1, and text as
/// the number it starts with; anything else, a number that is not finite included, stops PHP with
/// a type error, which is an error here.
fn xref_position(value: &PdfValue, data_len: usize) -> Result<Option<usize>> {
    let number = match value {
        PdfValue::Integer(n) => Some(*n as f64),
        PdfValue::Real(v) if v.is_finite() => Some(*v),
        PdfValue::Boolean(b) => Some(f64::from(u8::from(*b))),
        PdfValue::Name(text) => php_number_prefix(text.as_bytes()),
        PdfValue::LiteralString(text) => php_number_prefix(text),
        PdfValue::HexString(text) => php_number_prefix(text.as_bytes()),
        _ => None,
    }
    .ok_or_else(|| PdfError::CrossReference("invalid offset in cross-reference trailer".to_owned()))?;
    let position = number.trunc();
    let position = if position < 0.0 {
        (data_len as f64 + position).max(0.0)
    } else {
        position
    };
    Ok(usize::try_from(position as i64)
        .ok()
        .filter(|&position| position != 0))
}

/// The startxref position near the end of the document (`CrossReference::findStartXref`).
fn find_startxref(data: &[u8], limits: &ParserLimits, scans: &StreamScanMemo) -> XrefResult<usize> {
    let window_len = limits.trailer_search_length.min(data.len());
    let window_start = data.len() - window_len;
    let window = &data[window_start..];
    scans.cover(window_len);

    let (rel_pos, kw_len) = if let Some(p) = rfind_subslice(window, b"startxref") {
        (p, 9)
    } else if let Some(p) = rfind_subslice(window, b"startref") {
        // FPDI also accepts the "startref" typo
        (p, 8)
    } else {
        return Err(XrefFailure::Other(PdfError::CrossReference(
            "unable to find pointer to xref table (startxref)".to_owned(),
        )));
    };

    let invalid_data = || {
        XrefFailure::InvalidData(PdfError::CrossReference(
            "invalid data after startxref keyword".to_owned(),
        ))
    };
    let mut tok = SliceTokenizer::new(data, window_start + rel_pos + kw_len, scans);
    let mut vc = 0;
    let val = tok
        .read_value(limits, 0, &mut vc, &mut |_| Ok(None))
        .map_err(XrefFailure::Other)?
        .ok_or_else(invalid_data)?;
    match xref_position(&val, data.len()) {
        Ok(Some(position)) => Ok(position),
        // PHP compares the startxref value unsafely with `false`: 0 ends the chain at once.
        Ok(None) => Ok(0),
        Err(_) => Err(invalid_data()),
    }
}

/// Reads the cross-reference section at `offset` (`CrossReference::readXref` and
/// `initReaderInstance` in PHP).
#[allow(clippy::too_many_arguments)]
fn read_xref_section(
    data: &[u8],
    offset: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
    scans: &StreamScanMemo,
    decoded_bytes: &mut u64,
    trailer_scan: &mut Option<(usize, Option<usize>)>,
) -> XrefResult<XrefSection> {
    let incorrect_type = |what: &str| {
        XrefFailure::InvalidData(PdfError::CrossReference(format!(
            "the xref position points to an incorrect object type ({what})"
        )))
    };
    // Beyond the end of the document PHP reads no value at all.
    if offset >= data.len() {
        return Err(incorrect_type("nothing to read"));
    }

    let mut tok = SliceTokenizer::new(data, offset, scans);
    let mut vc = 0;
    // PHP reads the length of a stream only when it uses the stream, so an indirect /Length
    // is not resolved here either.
    let init = tok
        .read_value(limits, 0, &mut vc, &mut |dict: &PdfDictionary| {
            Ok(match dict.get("Length") {
                Some(PdfValue::Integer(n)) if *n >= 0 => usize::try_from(*n).ok(),
                _ => None,
            })
        })
        .map_err(XrefFailure::Other)
        .and_then(|init| init.ok_or_else(|| incorrect_type("nothing to read")));
    // The head of the section, and the bytes of a stream, which are copied from the document,
    // counted also when the value could not be read.
    scans.cover(tok.pos().saturating_sub(offset));
    let init = init?;

    match &init {
        PdfValue::Token(kw) if kw == "xref" => {
            let after_xref = tok.pos();
            // PHP falls back to reading the table line by line when the fixed 20-byte layout fails.
            match read_fixed_xref_table(data, after_xref, limits, scans) {
                Ok(section) => Ok(section),
                Err(_) => {
                    read_line_xref_table(data, after_xref, limits, total_entries_seen, trailer_scan, scans)
                }
            }
        }
        PdfValue::IndirectObject(obj) => {
            let stream: &PdfStream = match &obj.value {
                PdfValue::Stream(s) => s,
                _ => return Err(incorrect_type("not a stream")),
            };
            let is_xref = matches!(stream.dict.get("Type"), Some(PdfValue::Name(n)) if n == "XRef");
            if !is_xref {
                return Err(incorrect_type("not a cross-reference stream"));
            }
            check_encryption(&stream.dict).map_err(XrefFailure::Other)?;
            let raw = stream.raw().map_err(|_| {
                XrefFailure::Other(PdfError::CrossReference(
                    "cannot extract cross-reference stream".to_owned(),
                ))
            })?;
            parse_xref_stream(
                &stream.dict,
                raw,
                limits,
                total_entries_seen,
                decoded_bytes,
                scans,
                data.len(),
            )
            .map_err(XrefFailure::Other)
        }
        _ => Err(incorrect_type("neither the xref keyword nor an object")),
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

/// Reads a `xref` table laid out in fixed 20-byte entries (`FixedReader` in PHP), and its trailer.
///
/// PHP reads the entries of a subsection only when an object is looked up, so a count far larger
/// than the table costs it nothing. Here the subsection headers are collected now and the entries
/// that exist in the document are read at once, with the count as an upper bound.
fn read_fixed_xref_table(
    data: &[u8],
    start_pos: usize,
    limits: &ParserLimits,
    scans: &StreamScanMemo,
) -> XrefResult<XrefSection> {
    let mut tok = SliceTokenizer::new(data, start_pos, scans);
    let mut subsections: Vec<(usize, i64, i64)> = Vec::new();
    let mut trailer_pos = start_pos;
    let mut last_line_start: Option<usize> = None;
    let mut validity_checked = false;
    // What ends the reading with an error: it is answered once the lines read are counted.
    let mut failure: Option<XrefFailure> = None;
    // How far the reader came, also when it goes back for the trailer it found.
    let mut read_to = start_pos;

    while failure.is_none() {
        let Some(line) = tok.read_line_max(20) else {
            break;
        };
        read_to = tok.pos();
        if find_subslice(line, b"trailer").is_some() {
            trailer_pos = last_line_start.unwrap_or(tok.pos());
            tok.set_pos(trailer_pos);
            break;
        }
        // Lines that are not a subsection header are skipped.
        let Some((start_object, entry_count)) = sscanf_two_ints(line) else {
            continue;
        };
        if start_object < 0 || entry_count < 0 {
            failure = Some(XrefFailure::InvalidData(PdfError::CrossReference(
                "invalid object number or entry count in xref subsection".to_owned(),
            )));
            break;
        }
        let entries_pos = tok.pos();
        if !validity_checked && entry_count > 0 {
            // The first entry shows whether the entries are 20 bytes long ("0000000000 65535 f "
            // followed by an end of line): 21 bytes, of which the first 20 have 18 after trimming.
            match tok.read_bytes(21) {
                Some(next_line)
                    if php_trim(next_line).len() == 21 && php_trim(&next_line[..20]).len() == 18 => {}
                Some(_) => {
                    failure = Some(XrefFailure::Other(PdfError::CrossReference(
                        "cross-reference entries are not 20 bytes long".to_owned(),
                    )));
                    break;
                }
                None => {
                    failure = Some(XrefFailure::Other(PdfError::CrossReference(
                        "cross-reference entries are larger than 20 bytes".to_owned(),
                    )));
                    break;
                }
            }
            validity_checked = true;
        }
        // The reader only moves forward, so a header can name the position of the last one and
        // of no other: a search through all of them would grow with the square of their number.
        match subsections.last_mut() {
            Some(entry) if entry.0 == entries_pos => *entry = (entries_pos, start_object, entry_count),
            _ => subsections.push((entries_pos, start_object, entry_count)),
        }
        let last = entries_pos.saturating_add((entry_count as usize).saturating_mul(20));
        last_line_start = Some(last);
        tok.set_pos(last);
    }
    // The lines the reader went over: also when it scanned on to the end of the document because
    // no line of 20 bytes held the word "trailer", when it goes back for the trailer it found
    // far away, and when it failed after them.
    scans.cover(read_to.saturating_sub(start_pos));
    if let Some(failure) = failure {
        return Err(failure);
    }
    if let Some(last) = last_line_start {
        tok.set_pos(last);
    }

    if subsections.is_empty() {
        return Err(XrefFailure::Other(PdfError::CrossReference(
            "no entries found in cross-reference".to_owned(),
        )));
    }

    let trailer = parse_trailer_dict(data, trailer_pos, limits, scans)?;
    Ok(XrefSection {
        trailer,
        entries: Vec::new(),
        fixed: Some(subsections),
    })
}

/// Whether the entry for the first object of a subsection is free or cannot be read.
fn subsection_entry_is_free(data: &[u8], base: usize) -> bool {
    match data.get(base..base + 20) {
        Some(line) => line[17] == b'f',
        None => true,
    }
}

/// The in-use entries of a table read in the fixed layout.
fn fixed_table_entries(
    data: &[u8],
    subsections: &[(usize, i64, i64)],
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
    scans: &StreamScanMemo,
) -> Result<Vec<(u32, XrefEntry)>> {
    // In table order, an object number once: PHP takes an object from the first subsection
    // that lists it.
    let mut decided: HashSet<u32> = HashSet::new();
    let mut entries = Vec::new();
    for (base, start_object, entry_count) in subsections {
        // The entries the document holds; a count may run past its end.
        scans.cover(
            (*entry_count as usize)
                .saturating_mul(20)
                .min(data.len().saturating_sub(*base)),
        );
        for i in 0..*entry_count {
            let Some(at) = usize::try_from(*base as i128 + i128::from(i) * 20).ok() else {
                break;
            };
            // Fewer than 20 bytes left: PHP finds no entry from here on.
            let Some(line) = data.get(at..at + 20) else {
                break;
            };
            *total_entries_seen = total_entries_seen.saturating_add(1);
            if *total_entries_seen > limits.max_xref_entries {
                return Err(PdfError::LimitExceeded(format!(
                    "cross-reference entry count exceeds maximum ({})",
                    limits.max_xref_entries
                )));
            }
            let Some(obj_num) = start_object.checked_add(i).and_then(|n| u32::try_from(n).ok()) else {
                continue;
            };
            if !decided.insert(obj_num) {
                continue;
            }
            // PHP treats every entry as in use unless its flag byte is "f".
            if line[17] == b'f' {
                continue;
            }
            let offset_text = String::from_utf8_lossy(&line[0..10]).into_owned();
            let generation_text = String::from_utf8_lossy(&line[11..16]).into_owned();
            entries.push((
                obj_num,
                XrefEntry::Uncompressed {
                    offset: entry_offset(php_int_prefix(&offset_text), data.len()),
                    generation: u16::try_from(php_int_prefix(&generation_text)).unwrap_or(0),
                },
            ));
        }
    }
    Ok(entries)
}

/// The position an entry's offset field names: negative ones count from the end of the document.
fn entry_offset(offset: i64, data_len: usize) -> usize {
    usize::try_from(offset)
        .unwrap_or_else(|_| data_len.saturating_add_signed(isize::try_from(offset).unwrap_or(isize::MIN)))
}

/// Reads a `xref` table line by line, for tables whose lines are not 20 bytes long (`LineReader`
/// in PHP), and its trailer.
fn read_line_xref_table(
    data: &[u8],
    start_pos: usize,
    limits: &ParserLimits,
    total_entries_seen: &mut usize,
    trailer_scan: &mut Option<(usize, Option<usize>)>,
    scans: &StreamScanMemo,
) -> XrefResult<XrefSection> {
    // The table ends at the next "trailer" keyword, wherever it is.
    let rel_trailer = find_trailer(data, start_pos, trailer_scan, scans).ok_or_else(|| {
        XrefFailure::Other(PdfError::CrossReference(
            "unexpected end of cross reference: \"trailer\" keyword not found".to_owned(),
        ))
    })?;

    let xref_text = &data[start_pos..rel_trailer];
    // The table is read line by line, after the search for its end.
    scans.cover(xref_text.len());
    // The line endings in the first 100 bytes decide how the table is split into lines.
    let endings = line_endings(&xref_text[..xref_text.len().min(100)]);
    if endings.is_empty() {
        return Err(XrefFailure::Other(PdfError::CrossReference(
            "no data found in cross-reference".to_owned(),
        )));
    }
    let only_ending = (endings.len() == 1).then(|| endings[0]);

    let mut current_obj: i64 = 0;
    // In table order: PHP's LineReader stores the last entry for an object.
    let mut offsets: Vec<(u32, XrefEntry)> = Vec::new();
    for line in split_lines(xref_text, only_ending) {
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
                    return Err(XrefFailure::Other(PdfError::LimitExceeded(format!(
                        "cross-reference entry count exceeds maximum ({})",
                        limits.max_xref_entries
                    ))));
                }
                if let Ok(obj_num) = u32::try_from(current_obj) {
                    offsets.push((
                        obj_num,
                        XrefEntry::Uncompressed {
                            offset: entry_offset(php_int_prefix(&text(first)), data.len()),
                            generation: u16::try_from(php_int_prefix(&text(second))).unwrap_or(0),
                        },
                    ));
                }
                current_obj = current_obj.saturating_add(1);
            }
            [_, _, flag] if *flag == b"f" => current_obj = current_obj.saturating_add(1),
            _ => {
                return Err(XrefFailure::Other(PdfError::CrossReference(format!(
                    "unexpected data in xref table: '{}'",
                    String::from_utf8_lossy(line)
                ))));
            }
        }
    }

    let trailer = parse_trailer_dict(data, rel_trailer, limits, scans)?;
    Ok(XrefSection {
        trailer,
        entries: offsets,
        fixed: None,
    })
}

/// The kinds of line ending in `text`, in the order `preg_match_all("/(\r\n|\n|\r)/")` finds them.
fn line_endings(text: &[u8]) -> Vec<&[u8]> {
    let mut endings: Vec<&[u8]> = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let ending: &[u8] = match text[at] {
            b'\r' if text.get(at + 1) == Some(&b'\n') => b"\r\n",
            b'\r' => b"\r",
            b'\n' => b"\n",
            _ => {
                at += 1;
                continue;
            }
        };
        if !endings.contains(&ending) {
            endings.push(ending);
        }
        at += ending.len();
    }
    endings
}

/// Splits `text` into lines on every kind of line ending, dropping empty lines. With `only`, it
/// splits on that sequence alone and keeps empty lines, as `explode()` does in PHP.
fn split_lines<'a>(text: &'a [u8], only: Option<&'a [u8]>) -> Vec<&'a [u8]> {
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < text.len() {
        let ending_len = match only {
            Some(ending) if text[i..].starts_with(ending) => ending.len(),
            Some(_) => {
                i += 1;
                continue;
            }
            None => match text[i] {
                b'\r' => 1 + usize::from(text.get(i + 1) == Some(&b'\n')),
                b'\n' => 1,
                _ => {
                    i += 1;
                    continue;
                }
            },
        };
        lines.push(&text[start..i]);
        i += ending_len;
        start = i;
    }
    lines.push(&text[start..]);
    if only.is_none() {
        lines.retain(|line| !line.is_empty());
    }
    lines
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

/// Position of the first `trailer` in `data` at or after `start`.
///
/// A search covers everything from its start to the end of its first hit, or to the end of the
/// document when there is none. A later search that starts at or after that start, and before its
/// hit, needs no scan; one that starts earlier only scans what lies before it.
fn find_trailer(
    data: &[u8],
    start: usize,
    scan: &mut Option<(usize, Option<usize>)>,
    scans: &StreamScanMemo,
) -> Option<usize> {
    let end = |hit: Option<usize>, until: usize| {
        hit.map_or(until, |at| at + b"trailer".len())
            .saturating_sub(start)
    };
    if let Some((from, found)) = *scan {
        match found {
            // Nothing lies between `from` and the hit, so a start in between needs no scan.
            Some(hit) if start >= from && start <= hit => return Some(hit),
            None if start >= from => return None,
            None => {
                let hit = find_subslice(&data[start..from], b"trailer").map(|at| start + at);
                scans.cover(end(hit, from));
                if hit.is_some() {
                    *scan = Some((start, hit));
                }
                return hit;
            }
            Some(_) => {}
        }
    }
    let found = find_subslice(&data[start..], b"trailer").map(|at| start + at);
    scans.cover(end(found, data.len()));
    *scan = Some((start, found));
    found
}

/// Reads the `trailer` keyword and the trailer dictionary (`AbstractReader::readTrailer` in PHP).
///
/// The tokenizer searches with a memo of its own and counts into the document's: the bytes it
/// moved over are counted, also when the trailer cannot be read.
fn parse_trailer_dict(
    data: &[u8],
    pos: usize,
    limits: &ParserLimits,
    scans: &StreamScanMemo,
) -> XrefResult<PdfDictionary> {
    let unexpected_end = |what: &str| -> XrefResult<PdfDictionary> {
        Err(XrefFailure::Other(PdfError::CrossReference(format!(
            "unexpected end of cross reference: {what}"
        ))))
    };
    let own = StreamScanMemo::sharing(scans);
    let mut tok = SliceTokenizer::new(data, pos, &own);
    let result = match tok.next_token() {
        None => unexpected_end("\"trailer\" keyword expected, got an invalid object type"),
        Some(keyword) if keyword != "trailer" => {
            if keyword.len() == 1
                && matches!(
                    keyword.as_bytes()[0],
                    b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/'
                )
            {
                unexpected_end("\"trailer\" keyword expected, got an invalid object type")
            } else {
                unexpected_end(&format!("\"trailer\" keyword expected, got: {keyword}"))
            }
        }
        Some(_) => {
            let mut vc = 0;
            match tok.read_value(limits, 0, &mut vc, &mut |_| Ok(None)) {
                Ok(Some(PdfValue::Dictionary(trailer))) => Ok(trailer),
                // A type error, the data ending inside the dictionary included.
                Err(PdfError::Type(_)) | Ok(_) => unexpected_end("trailer not found"),
                Err(error) => Err(XrefFailure::Other(error)),
            }
        }
    };
    own.cover(tok.pos().saturating_sub(pos));
    result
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
    scans: &StreamScanMemo,
    input_bytes: usize,
) -> Result<XrefSection> {
    let decoded = decode_stream_filters_counted(
        raw_stream,
        dict,
        limits,
        decoded_bytes,
        DecodeCost {
            scans,
            input_bytes,
            raw_read_before: false,
        },
    )?;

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
        fixed: None,
    })
}

fn read_be_uint(bytes: &[u8]) -> u64 {
    let mut acc: u64 = 0;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}
