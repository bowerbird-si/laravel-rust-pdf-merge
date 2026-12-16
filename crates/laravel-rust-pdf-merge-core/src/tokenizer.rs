//! Slice-based PDF tokenizer and value parser.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/Tokenizer.php`
//! and `src/PdfParser/PdfParser.php`.

use crate::error::{PdfError, Result};
use crate::limits::ParserLimits;
use crate::types::{PdfDictionary, PdfIndirectObject, PdfIndirectRef, PdfStream, PdfValue};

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

/// Cursor-based PDF tokenizer over a borrowed byte slice.
pub(crate) struct SliceTokenizer<'a> {
    data: &'a [u8],
    pos: usize,
    stack: Vec<String>,
}

impl<'a> SliceTokenizer<'a> {
    pub(crate) fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos: pos.min(data.len()),
            stack: Vec::new(),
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
        *value_count = value_count.saturating_add(1);
        if *value_count > limits.max_nested_objects_count {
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
                    // Check for `N G obj` or `N G R` if the first token is a non-negative integer
                    if let PdfValue::Integer(n) = num_val
                        && n >= 0
                        && let Some(tok2) = self.next_token()
                    {
                        if let Some(PdfValue::Integer(g)) = parse_pdf_number(&tok2)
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
                                let inner = self
                                    .read_value(limits, level, value_count, resolve_length)?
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
                            } else if tok3 == "R" {
                                let obj_num = u32::try_from(n).map_err(|_| {
                                    PdfError::Parser(format!("referenced object number out of range: {n}"))
                                })?;
                                let gen_num = u16::try_from(g).map_err(|_| {
                                    PdfError::Parser(format!("referenced generation out of range: {g}"))
                                })?;
                                return Ok(PdfValue::IndirectRef(PdfIndirectRef::new(obj_num, gen_num)));
                            } else {
                                self.push_stack(tok3);
                            }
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
        if level > limits.max_nested_object_level {
            return Err(PdfError::LimitExceeded(format!(
                "maximum nested object depth ({}) exceeded",
                limits.max_nested_object_level
            )));
        }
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
        if level > limits.max_nested_object_level {
            return Err(PdfError::LimitExceeded(format!(
                "maximum nested object depth ({}) exceeded",
                limits.max_nested_object_level
            )));
        }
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
            if tok != "/" {
                return Err(PdfError::Parser(format!(
                    "expected '/' for dictionary key, got '{tok}'"
                )));
            }
            let key = self.parse_name();
            let Some(val) = self.read_value(limits, level, value_count, resolve_length)? else {
                return Err(PdfError::Parser(format!(
                    "unexpected EOF reading value for dictionary key '/{key}'"
                )));
            };
            dict.insert(key, val);
        }
        Ok(dict)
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
        // Advance past the mandatory newline following `stream` (matching PdfStream::parse)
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
            // Verify `endstream` follows (matching PdfStream::getStream)
            let mut check = SliceTokenizer::new(self.data, stream_end);
            if check.next_token().as_deref() == Some("endstream") {
                self.pos = check.pos();
                return Ok(PdfStream::new(dict, self.data[stream_start..stream_end].to_vec()));
            }
        }

        // Fallback: scan forward for `endstream` (matching PdfStream::extractStream)
        let haystack = &self.data[stream_start..];
        let end_rel = find_subslice(haystack, b"endstream")
            .ok_or_else(|| PdfError::Type("cannot extract stream: missing 'endstream'".to_owned()))?;
        let mut raw = &haystack[..end_rel];
        if raw.ends_with(b"\r\n") {
            raw = &raw[..raw.len() - 2];
        } else if raw.ends_with(b"\n") {
            raw = &raw[..raw.len() - 1];
        }
        let bytes = if raw.iter().all(|&b| is_pdf_whitespace(b)) {
            Vec::new()
        } else {
            raw.to_vec()
        };
        self.pos = stream_start + end_rel + b"endstream".len();
        Ok(PdfStream::new(dict, bytes))
    }
}

/// Parses a PDF numeric token into `PdfValue::Integer` or `PdfValue::Real`.
pub(crate) fn parse_pdf_number(tok: &str) -> Option<PdfValue> {
    if tok.is_empty() {
        return None;
    }
    let bytes = tok.as_bytes();
    let mut i = 0;
    if bytes[0] == b'+' || bytes[0] == b'-' {
        i = 1;
        if i == bytes.len() {
            return None;
        }
    }
    let mut has_digit = false;
    let mut has_dot = false;
    while i < bytes.len() {
        match bytes[i] {
            b'0'..=b'9' => has_digit = true,
            b'.' if !has_dot => has_dot = true,
            _ => return None,
        }
        i += 1;
    }
    if !has_digit {
        return None;
    }
    if !has_dot && let Ok(v) = tok.parse::<i64>() {
        return Some(PdfValue::Integer(v));
    }
    tok.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .map(PdfValue::Real)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}
