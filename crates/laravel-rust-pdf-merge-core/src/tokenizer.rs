//! Slice-based PDF tokenizer and value parser.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/Tokenizer.php`
//! and `src/PdfParser/PdfParser.php`.

use std::cell::Cell;

use crate::error::{PdfError, Result};
use crate::limits::ParserLimits;
use crate::types::{
    PdfDictionary, PdfIndirectObject, PdfIndirectRef, PdfStream, PdfValue, escape_pdf_name, unescape_pdf_name,
};

/// Returns true if `b` is a PDF whitespace byte (PDF 32000-1 Table 1).
#[inline]
pub(crate) const fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0x00 | 0x09 | 0x0A | 0x0C | 0x0D | 0x20)
}

/// Returns true if `b` is a PDF delimiter byte (PDF 32000-1 Table 2).
#[inline]
pub(crate) const fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

/// Remembers where the last search for `endstream` ended (see [`StreamScanMemo::find_endstream`]).
#[derive(Debug, Default)]
pub(crate) struct StreamScanMemo {
    /// Start of the last search and its result: the position of the first `endstream` at or after
    /// that start, or `None` when the document has none from there on.
    last: Cell<Option<(usize, Option<usize>)>>,
}

impl StreamScanMemo {
    /// Position of the first `endstream` in `data` at or after `start`.
    ///
    /// A search covers everything from its start to the first hit or to the end of the document,
    /// so a later search that starts at or after that start needs no scan. Without this, a document
    /// whose streams lack `endstream` would be scanned to its end once per stream.
    pub(crate) fn find_endstream(&self, data: &[u8], start: usize) -> Option<usize> {
        if let Some((scanned_from, found)) = self.last.get()
            && start >= scanned_from
        {
            return found;
        }
        let found = find_subslice(&data[start.min(data.len())..], b"endstream").map(|at| start + at);
        self.last.set(Some((start, found)));
        found
    }
}

/// Cursor-based PDF tokenizer over a borrowed byte slice.
pub(crate) struct SliceTokenizer<'a> {
    data: &'a [u8],
    pos: usize,
    stack: Vec<String>,
    scans: &'a StreamScanMemo,
}

impl<'a> SliceTokenizer<'a> {
    pub(crate) fn new(data: &'a [u8], pos: usize, scans: &'a StreamScanMemo) -> Self {
        Self {
            data,
            pos: pos.min(data.len()),
            stack: Vec::new(),
            scans,
        }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn set_pos(&mut self, pos: usize) {
        self.pos = pos.min(self.data.len());
    }

    pub(crate) fn push_stack(&mut self, token: String) {
        self.stack.push(token);
    }

    pub(crate) fn peek_byte(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    pub(crate) fn skip_whitespace(&mut self) {
        while let Some(&b) = self.data.get(self.pos) {
            if is_pdf_whitespace(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    pub(crate) fn skip_line(&mut self) {
        while let Some(&b) = self.data.get(self.pos) {
            self.pos += 1;
            if b == b'\n' {
                break;
            }
            if b == b'\r' {
                if self.data.get(self.pos) == Some(&b'\n') {
                    self.pos += 1;
                }
                break;
            }
        }
    }

    pub(crate) fn read_line(&mut self) -> Option<&'a [u8]> {
        if self.pos >= self.data.len() {
            return None;
        }
        let start = self.pos;
        while let Some(&b) = self.data.get(self.pos) {
            if b == b'\n' {
                let line = &self.data[start..self.pos];
                self.pos += 1;
                return Some(line);
            }
            if b == b'\r' {
                let line = &self.data[start..self.pos];
                self.pos += 1;
                if self.data.get(self.pos) == Some(&b'\n') {
                    self.pos += 1;
                }
                return Some(line);
            }
            self.pos += 1;
        }
        Some(&self.data[start..self.pos])
    }

    /// Reads a line of at most `max` bytes, as `StreamReader::readLine($len)` does in PHP.
    pub(crate) fn read_line_max(&mut self, max: usize) -> Option<&'a [u8]> {
        if self.pos >= self.data.len() {
            return None;
        }
        let start = self.pos;
        let mut end = self.pos;
        while end < self.data.len() && end - start < max {
            let b = self.data[end];
            end += 1;
            if b == b'\n' {
                break;
            }
            if b == b'\r' {
                if self.data.get(end) == Some(&b'\n') {
                    end += 1;
                }
                break;
            }
        }
        self.pos = end;
        Some(&self.data[start..end])
    }

    pub(crate) fn next_token(&mut self) -> Option<String> {
        if let Some(tok) = self.stack.pop() {
            return Some(tok);
        }

        loop {
            self.skip_whitespace();
            let b = *self.data.get(self.pos)?;
            self.pos += 1;

            match b {
                b'%' => {
                    self.skip_line();
                    continue;
                }
                b'/' | b'[' | b']' | b'(' | b')' | b'{' | b'}' | b'<' | b'>' => {
                    return Some((b as char).to_string());
                }
                _ => {
                    let start = self.pos - 1;
                    while let Some(&next) = self.data.get(self.pos) {
                        if is_pdf_whitespace(next) || is_pdf_delimiter(next) {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = &self.data[start..self.pos];
                    return Some(String::from_utf8_lossy(slice).into_owned());
                }
            }
        }
    }

    /// Reads a PDF value with recursion-depth and nested-object-count bounds.
    ///
    /// When `stream_resolver` is `Some`, indirect objects containing `stream ... endstream`
    /// resolve `/Length` via the callback (or scan to `endstream`).
    pub(crate) fn read_value<F>(
        &mut self,
        limits: &ParserLimits,
        level: usize,
        value_count: &mut usize,
        resolve_length: &mut F,
    ) -> Result<Option<PdfValue>>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        let Some(token) = self.next_token() else {
            return Ok(None);
        };
        self.read_value_from_token(token, limits, level, value_count, resolve_length)
            .map(Some)
    }

    pub(crate) fn read_value_from_token<F>(
        &mut self,
        token: String,
        limits: &ParserLimits,
        level: usize,
        value_count: &mut usize,
        resolve_length: &mut F,
    ) -> Result<PdfValue>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        // As in PHP, the count is checked before it is increased.
        let seen = *value_count;
        *value_count = seen.saturating_add(1);
        if seen > limits.max_nested_objects_count {
            return Err(PdfError::LimitExceeded(format!(
                "maximum nested object count ({}) exceeded",
                limits.max_nested_objects_count
            )));
        }
        if level > limits.max_nested_object_level {
            return Err(PdfError::LimitExceeded(format!(
                "maximum nested object depth ({}) exceeded",
                limits.max_nested_object_level
            )));
        }

        match token.as_str() {
            "(" => Ok(PdfValue::LiteralString(self.parse_literal_string())),
            "<" => {
                if self.peek_byte() == Some(b'<') {
                    self.pos += 1;
                    // Entries sit one level below the dictionary's own.
                    let dict = self.parse_dictionary(limits, level + 1, value_count, resolve_length)?;
                    Ok(PdfValue::Dictionary(dict))
                } else {
                    let hex = self.parse_hex_string()?;
                    Ok(PdfValue::HexString(hex))
                }
            }
            "/" => Ok(PdfValue::Name(self.parse_name())),
            "[" => {
                let arr = self.parse_array(limits, level + 1, value_count, resolve_length)?;
                Ok(PdfValue::Array(arr))
            }
            "true" => Ok(PdfValue::Boolean(true)),
            "false" => Ok(PdfValue::Boolean(false)),
            "null" => Ok(PdfValue::Null),
            _ => {
                if let Some(num_val) = parse_pdf_number(&token) {
                    // `N G obj` or `N G R`: PHP casts both numbers to integers.
                    if let Some(n) = numeric_to_i64(&num_val)
                        && n >= 0
                        && let Some(tok2) = self.next_token()
                    {
                        if let Some(g) = parse_pdf_number(&tok2).as_ref().and_then(numeric_to_i64)
                            && g >= 0
                            && let Some(tok3) = self.next_token()
                        {
                            if tok3 == "obj" {
                                let obj_num = u32::try_from(n).map_err(|_| {
                                    PdfError::Parser(format!("object number out of range: {n}"))
                                })?;
                                let gen_num = u16::try_from(g).map_err(|_| {
                                    PdfError::Parser(format!("generation number out of range: {g}"))
                                })?;
                                // A value that is itself an `N G obj` counts as a level, so
                                // that a long chain of them cannot exhaust the stack.
                                let inner = self
                                    .read_value(limits, level + 1, value_count, resolve_length)?
                                    .ok_or_else(|| {
                                        PdfError::Parser(format!("unexpected EOF inside object {obj_num}"))
                                    })?;
                                let final_val = if let Some(next_tok) = self.next_token() {
                                    if next_tok == "stream" {
                                        let dict = match inner {
                                            PdfValue::Dictionary(d) => d,
                                            _ => {
                                                return Err(PdfError::Type(
                                                    "stream must be preceded by a dictionary".to_owned(),
                                                ));
                                            }
                                        };
                                        let stream = self.parse_stream(dict, limits, resolve_length)?;
                                        PdfValue::Stream(stream)
                                    } else {
                                        self.push_stack(next_tok);
                                        inner
                                    }
                                } else {
                                    inner
                                };
                                return Ok(PdfValue::IndirectObject(Box::new(PdfIndirectObject::new(
                                    obj_num, gen_num, final_val,
                                ))));
                            }
                            if tok3 == "R" {
                                let obj_num = u32::try_from(n).map_err(|_| {
                                    PdfError::Parser(format!("referenced object number out of range: {n}"))
                                })?;
                                let gen_num = u16::try_from(g).map_err(|_| {
                                    PdfError::Parser(format!("referenced generation out of range: {g}"))
                                })?;
                                return Ok(PdfValue::IndirectRef(PdfIndirectRef::new(obj_num, gen_num)));
                            }
                            self.push_stack(tok3);
                        }
                        self.push_stack(tok2);
                    }
                    Ok(num_val)
                } else {
                    Ok(PdfValue::Token(token))
                }
            }
        }
    }

    fn parse_literal_string(&mut self) -> Vec<u8> {
        let start = self.pos;
        let mut depth: usize = 1;
        while depth > 0 && self.pos < self.data.len() {
            match self.data[self.pos] {
                b'(' => {
                    depth += 1;
                    self.pos += 1;
                }
                b')' => {
                    depth -= 1;
                    self.pos += 1;
                }
                b'\\' => {
                    self.pos = (self.pos + 2).min(self.data.len());
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        let end = if depth == 0 && self.pos > start {
            self.pos - 1
        } else {
            self.pos
        };
        self.data[start..end].to_vec()
    }

    fn parse_hex_string(&mut self) -> Result<String> {
        let start = self.pos;
        while self.pos < self.data.len() {
            if self.data[self.pos] == b'>' {
                let s = String::from_utf8_lossy(&self.data[start..self.pos]).into_owned();
                self.pos += 1;
                return Ok(s);
            }
            self.pos += 1;
        }
        Err(PdfError::Parser("unterminated hexadecimal string".to_owned()))
    }

    fn parse_name(&mut self) -> String {
        let Some(b) = self.peek_byte() else {
            return String::new();
        };
        if is_pdf_whitespace(b) || is_pdf_delimiter(b) {
            return String::new();
        }
        let start = self.pos;
        while let Some(&ch) = self.data.get(self.pos) {
            if is_pdf_whitespace(ch) || is_pdf_delimiter(ch) {
                break;
            }
            self.pos += 1;
        }
        String::from_utf8_lossy(&self.data[start..self.pos]).into_owned()
    }

    fn parse_array<F>(
        &mut self,
        limits: &ParserLimits,
        level: usize,
        value_count: &mut usize,
        resolve_length: &mut F,
    ) -> Result<Vec<PdfValue>>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        let mut items = Vec::new();
        loop {
            let Some(tok) = self.next_token() else {
                return Err(PdfError::Parser("unterminated PDF array".to_owned()));
            };
            if tok == "]" {
                break;
            }
            let val = self.read_value_from_token(tok, limits, level, value_count, resolve_length)?;
            items.push(val);
        }
        Ok(items)
    }

    /// Parses `<< /Key value ... >>` (`PdfDictionary::parse` in PHP).
    ///
    /// `level` is the level of the entries, one below the dictionary's own.
    fn parse_dictionary<F>(
        &mut self,
        limits: &ParserLimits,
        level: usize,
        value_count: &mut usize,
        resolve_length: &mut F,
    ) -> Result<PdfDictionary>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        let mut dict = PdfDictionary::new();
        loop {
            let Some(tok) = self.next_token() else {
                return Err(PdfError::Parser("unterminated PDF dictionary".to_owned()));
            };
            if tok == ">" {
                if self.peek_byte() == Some(b'>') {
                    self.pos += 1;
                    break;
                }
                return Err(PdfError::Parser(
                    "malformed dictionary closing delimiter".to_owned(),
                ));
            }
            // The key is read as a value, as in PHP, so that it counts toward the limits.
            let key = self.read_value_from_token(tok, limits, level, value_count, resolve_length)?;
            let PdfValue::Name(key) = key else {
                // Not a key: FPDI ignores everything up to the closing ">>".
                self.skip_to_dictionary_end()?;
                break;
            };
            let Some(val) = self.read_value(limits, level, value_count, resolve_length)? else {
                return Err(PdfError::Parser(
                    "unexpected EOF reading value for dictionary key".to_owned(),
                ));
            };
            // A key without a value right before ">>" is dropped.
            if matches!(&val, PdfValue::Token(t) if t == ">") && self.peek_byte() == Some(b'>') {
                self.pos += 1;
                break;
            }
            if val.is_null() {
                continue;
            }
            // Keys are stored as FPDI stores them: unescaped, then escaped again.
            dict.insert(escape_pdf_name(&unescape_pdf_name(&key)), val);
        }
        Ok(dict)
    }

    /// Skips tokens until the closing `>>` (two `>` tokens in a row).
    fn skip_to_dictionary_end(&mut self) -> Result<()> {
        let mut last = String::new();
        loop {
            let tok = self
                .next_token()
                .ok_or_else(|| PdfError::Parser("unterminated PDF dictionary".to_owned()))?;
            if tok == ">" && last == ">" {
                return Ok(());
            }
            last = tok;
        }
    }

    fn parse_stream<F>(
        &mut self,
        dict: PdfDictionary,
        limits: &ParserLimits,
        resolve_length: &mut F,
    ) -> Result<PdfStream>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        // Advance past the newline following `stream` (as PdfStream::parse does)
        let mut found_eol = false;
        while let Some(&b) = self.data.get(self.pos) {
            self.pos += 1;
            if b == b'\n' {
                found_eol = true;
                break;
            }
            if b == b'\r' {
                if self.data.get(self.pos) == Some(&b'\n') {
                    self.pos += 1;
                }
                found_eol = true;
                break;
            }
        }
        if !found_eol {
            return Err(PdfError::Type(
                "no newline found after 'stream' keyword".to_owned(),
            ));
        }

        let stream_start = self.pos;
        let declared_len = resolve_length(&dict)?;

        if let Some(len) = declared_len
            && len > 0
            && len <= limits.max_input_bytes
            && let Some(stream_end) = stream_start.checked_add(len)
            && stream_end <= self.data.len()
        {
            // The declared length is used only when `endstream` follows it (PdfStream::getStream).
            let mut check = SliceTokenizer::new(self.data, stream_end, self.scans);
            if check.next_token().as_deref() == Some("endstream") {
                self.pos = check.pos();
                return Ok(PdfStream::new(dict, self.data[stream_start..stream_end].to_vec()));
            }
        }

        // Fallback: the stream ends at the next `endstream` (PdfStream::extractStream).
        let end = self
            .scans
            .find_endstream(self.data, stream_start)
            .ok_or_else(|| PdfError::Type("cannot extract stream: missing 'endstream'".to_owned()))?;
        let mut raw = &self.data[stream_start..end];
        if raw.ends_with(b"\r\n") {
            raw = &raw[..raw.len() - 2];
        } else if raw.ends_with(b"\n") {
            raw = &raw[..raw.len() - 1];
        }
        // PHP's trim(): a stream of only these bytes is empty.
        let bytes = if raw
            .iter()
            .all(|&b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x00 | 0x0B))
        {
            Vec::new()
        } else {
            raw.to_vec()
        };
        self.pos = end + b"endstream".len();
        Ok(PdfStream::new(dict, bytes))
    }
}

/// Parses a numeric token as PHP's `is_numeric()` does: an optional sign, digits with an optional
/// fraction, and an optional exponent. A token without fraction or exponent that fits an integer
/// is an integer; every other numeric token is a finite real.
pub(crate) fn parse_pdf_number(tok: &str) -> Option<PdfValue> {
    let bytes = tok.as_bytes();
    let mut i = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let digits_start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let integer_digits = i - digits_start;
    let mut fraction_digits = 0;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let fraction_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        fraction_digits = i - fraction_start;
    }
    if integer_digits == 0 && fraction_digits == 0 {
        return None;
    }
    let mut exponent = false;
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        let mut j = i + 1;
        j += usize::from(matches!(bytes.get(j), Some(b'+' | b'-')));
        let exponent_start = j;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == exponent_start {
            return None;
        }
        i = j;
        exponent = true;
    }
    if i != bytes.len() {
        return None;
    }
    if !exponent
        && fraction_digits == 0
        && let Ok(v) = tok.parse::<i64>()
    {
        return Some(PdfValue::Integer(v));
    }
    tok.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .map(PdfValue::Real)
}

/// A numeric value truncated toward zero, as PHP's `(int)` cast does.
pub(crate) fn numeric_to_i64(value: &PdfValue) -> Option<i64> {
    value.as_i64().ok()
}

/// Position of the first occurrence of `needle` in `haystack`.
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut from = 0;
    while let Some(at) = haystack[from..].iter().position(|&b| b == first) {
        let at = from + at;
        if haystack[at + 1..].starts_with(rest) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// Position of the last occurrence of `needle` in `haystack`.
pub(crate) fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut end = haystack.len();
    while let Some(at) = haystack[..end].iter().rposition(|&b| b == first) {
        if haystack[at + 1..].starts_with(rest) {
            return Some(at);
        }
        end = at;
    }
    None
}
