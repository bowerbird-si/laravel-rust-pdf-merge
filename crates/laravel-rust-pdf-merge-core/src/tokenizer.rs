//! Slice-based PDF tokenizer and value parser.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/Tokenizer.php`
//! and `src/PdfParser/PdfParser.php`.

use std::cell::Cell;
use std::rc::Rc;

use crate::error::{PdfError, Result};
use crate::limits::ParserLimits;
use crate::types::{
    PdfArray, PdfDictionary, PdfIndirectObject, PdfIndirectRef, PdfStream, PdfValue, escape_pdf_name,
    unescape_pdf_name,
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

/// Remembers the outcome of the last search for `endstream` (see [`StreamScanMemo::find_endstream`])
/// and counts the bytes that reading a document covered (see [`StreamScanMemo::cover`]).
#[derive(Debug)]
pub(crate) struct StreamScanMemo {
    /// The search went from `from` to the end of the document, or up to the first hit.
    last: Cell<Option<(usize, Option<usize>)>>,
    /// The count of the document, shared with the memos of its object streams.
    covered: Rc<Cell<u64>>,
    repeated: Rc<Cell<usize>>,
}

impl Default for StreamScanMemo {
    fn default() -> Self {
        Self {
            last: Cell::new(None),
            covered: Rc::new(Cell::new(0)),
            repeated: Rc::new(Cell::new(0)),
        }
    }
}

/// The most a document may cost to read. An honest one reads each of its bytes once or twice; one
/// whose objects lie inside each other reads them many times over. FPDI has no such limit.
pub(crate) fn check_bytes_covered(covered: u64, input_bytes: usize, decoded_bytes: u64) -> Result<()> {
    let limit = (input_bytes as u64)
        .saturating_mul(4)
        .saturating_add(decoded_bytes.saturating_mul(4))
        .saturating_add(1 << 20);
    if covered > limit {
        return Err(PdfError::LimitExceeded(format!(
            "reading this document covered more than {limit} bytes"
        )));
    }
    Ok(())
}

impl StreamScanMemo {
    /// A memo for another buffer of the same document, an object stream: searches of its own,
    /// the same count.
    pub(crate) fn sharing(other: &Self) -> Self {
        Self {
            last: Cell::new(None),
            covered: Rc::clone(&other.covered),
            repeated: Rc::clone(&other.repeated),
        }
    }

    pub(crate) fn repeat(&self, n: usize, limits: &ParserLimits) -> Result<()> {
        let total = self.repeated.get().saturating_add(n);
        if total > limits.max_repeated_compressed_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "repeated compressed bytes exceed {}",
                limits.max_repeated_compressed_bytes
            )));
        }
        self.repeated.set(total);
        Ok(())
    }
    /// Counts the bytes a read or a search covered.
    pub(crate) fn cover(&self, bytes: usize) {
        self.covered.set(self.covered.get().saturating_add(bytes as u64));
    }

    /// The bytes counted so far.
    pub(crate) fn covered(&self) -> u64 {
        self.covered.get()
    }

    /// Position of the first `endstream` in `data` at or after `start`.
    ///
    /// A search covers everything from its start to the end of its first hit, or to the end of the
    /// document when there is none. A later search that starts at or after that start, and before
    /// its hit, needs no scan; one that starts earlier only scans what lies before it. Without
    /// this, a document whose streams lack `endstream` would be scanned to its end once per stream.
    ///
    /// `data` must be the same document for every call.
    pub(crate) fn find_endstream(&self, data: &[u8], start: usize) -> Option<usize> {
        if let Some((from, found)) = self.last.get() {
            match found {
                Some(hit) if start >= from && start <= hit => return Some(hit),
                None if start >= from => return None,
                None => {
                    let hit = find_subslice(&data[start..from], b"endstream").map(|at| start + at);
                    self.cover(
                        hit.map_or(from, |at| at + b"endstream".len())
                            .saturating_sub(start),
                    );
                    if hit.is_some() {
                        self.last.set(Some((start, hit)));
                    }
                    return hit;
                }
                Some(_) => {}
            }
        }
        let found = find_subslice(&data[start..], b"endstream").map(|at| start + at);
        self.cover(
            found
                .map_or(data.len(), |at| at + b"endstream".len())
                .saturating_sub(start),
        );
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

    pub(crate) fn xref_start(&mut self) -> usize {
        loop {
            self.skip_whitespace();
            if self.data.get(self.pos) != Some(&b'%') {
                return self.pos;
            }
            self.pos += 1;
            self.read_line_max(1024);
        }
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

    /// Whether `keyword` stands at the cursor as a token of [`Self::next_token`] would give it:
    /// after white space and comments, and ended by white space, a delimiter or the end of the
    /// data. The cursor moves past it when it does. What was skipped to find it is counted, so
    /// that a keyword need not be read as a token, which can be as long as the rest of the data.
    pub(crate) fn take_keyword(&mut self, keyword: &[u8]) -> bool {
        let start = self.pos;
        loop {
            match self.data.get(self.pos) {
                Some(&b) if is_pdf_whitespace(b) => self.pos += 1,
                // A comment is skipped with a line read of at most 1024 bytes, as `next_token` does.
                Some(b'%') => {
                    self.pos += 1;
                    self.read_line_max(1024);
                }
                _ => break,
            }
        }
        self.scans.cover(self.pos - start);
        let Some(bytes) = self.data.get(self.pos..self.pos.saturating_add(keyword.len())) else {
            return false;
        };
        if bytes != keyword {
            return false;
        }
        match self.data.get(self.pos + keyword.len()) {
            None => {}
            Some(&next) if is_pdf_whitespace(next) || is_pdf_delimiter(next) => {}
            Some(_) => return false,
        }
        self.pos += keyword.len();
        true
    }

    /// Reads exactly `len` bytes, or nothing when the data ends before (`StreamReader::readBytes`).
    pub(crate) fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let bytes = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    /// Reads a line of at most `max` bytes, as `StreamReader::readLine($length)` does in PHP.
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
                    // PHP skips a comment with a line read of at most 1024 bytes; what follows
                    // in a longer comment is tokenized like any other data.
                    self.read_line_max(1024);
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

    /// Reads the next PDF value with nesting-depth and value-count bounds.
    ///
    /// `None` is the `false` FPDI's parser returns when the data ends inside a value. When
    /// `resolve_length` is given, the `/Length` of a stream is resolved through it (or the stream
    /// is taken to end at `endstream`).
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
    }

    pub(crate) fn read_value_from_token<F>(
        &mut self,
        token: String,
        limits: &ParserLimits,
        level: usize,
        value_count: &mut usize,
        resolve_length: &mut F,
    ) -> Result<Option<PdfValue>>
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
            "(" => Ok(Some(PdfValue::LiteralString(self.parse_literal_string()))),
            "<" => {
                if self.peek_byte() == Some(b'<') {
                    self.pos += 1;
                    // Entries sit one level below the dictionary's own.
                    self.parse_dictionary(limits, level + 1, value_count, resolve_length)
                        .map(|dict| dict.map(PdfValue::Dictionary))
                } else {
                    self.parse_hex_string().map(|hex| hex.map(PdfValue::HexString))
                }
            }
            "/" => Ok(Some(PdfValue::Name(self.parse_name()))),
            "[" => self
                .parse_array(limits, level + 1, value_count, resolve_length)
                .map(|items| items.map(PdfValue::Array)),
            "true" => Ok(Some(PdfValue::Boolean(true))),
            "false" => Ok(Some(PdfValue::Boolean(false))),
            "null" => Ok(Some(PdfValue::Null)),
            _ => {
                if let Some(num_val) = parse_pdf_number(&token) {
                    // `N G obj` or `N G R`: PHP casts both numbers to integers.
                    if let Some((n, g, is_obj)) = self.indirect_head(&token)? {
                        if is_obj {
                            let (obj_num, gen_num) = object_head(n, g, "object")?;
                            // PHP reads an object's value with a counter of its own.
                            let mut inner_count = 0;
                            return self.read_indirect_object(
                                obj_num,
                                gen_num,
                                limits,
                                &mut inner_count,
                                resolve_length,
                            );
                        }
                        let (obj_num, gen_num) = object_head(n, g, "referenced object")?;
                        return Ok(Some(PdfValue::IndirectRef(PdfIndirectRef::new(obj_num, gen_num))));
                    }
                    Ok(Some(num_val))
                } else {
                    Ok(Some(PdfValue::Token(token)))
                }
            }
        }
    }

    /// For a number that another number follows: both, and whether `obj` comes after them (`true`)
    /// or `R` (`false`). `None` when it is neither; the tokens read are then put back.
    fn indirect_head(&mut self, token: &str) -> Result<Option<(i64, i64, bool)>> {
        let Some(n) = parse_pdf_number(token)
            .as_ref()
            .and_then(numeric_to_i64)
            .filter(|n| *n >= 0)
        else {
            return Ok(None);
        };
        let Some(tok2) = self.next_token() else {
            return Ok(None);
        };
        let Some(g) = parse_pdf_number(&tok2)
            .as_ref()
            .and_then(numeric_to_i64)
            .filter(|g| *g >= 0)
        else {
            self.push_stack(tok2);
            return Ok(None);
        };
        let Some(tok3) = self.next_token() else {
            self.push_stack(tok2);
            return Ok(None);
        };
        if tok3 == "obj" {
            return Ok(Some((n, g, true)));
        }
        if tok3 == "R" {
            return Ok(Some((n, g, false)));
        }
        self.push_stack(tok3);
        self.push_stack(tok2);
        Ok(None)
    }

    /// The value after `N G obj`, wrapped in that object (`PdfIndirectObject::parse` in PHP).
    ///
    /// PHP reads that value through a new `readValue()` call at nesting level 0, so one `N G obj`
    /// can sit inside another as often as a file likes. The heads met on the way are collected and
    /// wrapped around the value, innermost first, instead of nesting a Rust call for each. At most
    /// `max_nested_object_level` heads stand around one value; FPDI has no limit here.
    fn read_indirect_object<F>(
        &mut self,
        obj_num: u32,
        gen_num: u16,
        limits: &ParserLimits,
        value_count: &mut usize,
        resolve_length: &mut F,
    ) -> Result<Option<PdfValue>>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        // The heads still waiting for their value, outermost first.
        let mut heads: Vec<(u32, u16)> = Vec::new();
        let mut head = (obj_num, gen_num);
        let value = loop {
            let Some(token) = self.next_token() else {
                return Ok(None);
            };
            match self.indirect_head(&token)? {
                Some((n, g, true)) => {
                    // PHP reads the value of each head with a counter of its own.
                    *value_count = 1;
                    let (n, g) = object_head(n, g, "object")?;
                    // One head is current and the others wait; a further one is one too many.
                    if heads.len() + 1 >= limits.max_nested_object_level {
                        return Err(PdfError::LimitExceeded(format!(
                            "maximum nested object depth ({}) exceeded",
                            limits.max_nested_object_level
                        )));
                    }
                    heads.push(head);
                    head = (n, g);
                    continue;
                }
                // A reference is a value of its own: its tokens go back for the call below.
                Some((_, g, false)) => {
                    self.push_stack("R".to_owned());
                    self.push_stack(g.to_string());
                }
                None => {}
            }
            break self.read_value_from_token(token, limits, 0, value_count, resolve_length)?;
        };
        let Some(mut value) = value else {
            return Ok(None);
        };

        loop {
            value = match self.next_token() {
                Some(token) if token == "stream" => {
                    let PdfValue::Dictionary(dict) = value else {
                        return Err(PdfError::Type(
                            "stream must be preceded by a dictionary".to_owned(),
                        ));
                    };
                    PdfValue::Stream(self.parse_stream(dict, limits, resolve_length)?)
                }
                Some(token) => {
                    self.push_stack(token);
                    value
                }
                None => value,
            };
            value = PdfValue::IndirectObject(Box::new(PdfIndirectObject::new(head.0, head.1, value)));
            match heads.pop() {
                Some(outer) => head = outer,
                None => return Ok(Some(value)),
            }
        }
    }

    /// The content of a `(...)` string. One that never closes takes all that is left of the
    /// data, as in PHP.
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
        // The closing bracket belongs to the string only when the string was closed.
        let len = self.pos - start - usize::from(depth == 0);
        self.data[start..start + len].to_vec()
    }

    fn parse_hex_string(&mut self) -> Result<Option<String>> {
        let start = self.pos;
        while self.pos < self.data.len() {
            if self.data[self.pos] == b'>' {
                let s = String::from_utf8_lossy(&self.data[start..self.pos]).into_owned();
                self.pos += 1;
                return Ok(Some(s));
            }
            self.pos += 1;
        }
        Ok(None)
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
    ) -> Result<Option<PdfArray>>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        let mut items = Vec::new();
        loop {
            let Some(tok) = self.next_token() else {
                return Ok(None);
            };
            if tok == "]" {
                break;
            }
            let Some(val) = self.read_value_from_token(tok, limits, level, value_count, resolve_length)?
            else {
                return Ok(None);
            };
            items.push(val);
        }
        Ok(Some(items.into()))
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
    ) -> Result<Option<PdfDictionary>>
    where
        F: FnMut(&PdfDictionary) -> Result<Option<usize>>,
    {
        let mut dict = PdfDictionary::new();
        loop {
            let Some(tok) = self.next_token() else {
                return Ok(None);
            };
            if tok == ">" && self.peek_byte() == Some(b'>') {
                self.pos += 1;
                break;
            }
            // The key is read as a value, as in PHP, so that it counts toward the limits.
            let Some(key) = self.read_value_from_token(tok, limits, level, value_count, resolve_length)?
            else {
                return Ok(None);
            };
            let PdfValue::Name(key) = key else {
                // Not a key: FPDI ignores everything up to the closing ">>" and keeps
                // the entries it has.
                return self.skip_to_dictionary_end().map(|closed| closed.then_some(dict));
            };
            let Some(val) = self.read_value(limits, level, value_count, resolve_length)? else {
                return Ok(None);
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
        Ok(Some(dict))
    }

    /// Skips tokens until the closing `>>` (two `>` tokens in a row). `false` when the data ends
    /// first.
    fn skip_to_dictionary_end(&mut self) -> Result<bool> {
        let mut last = String::new();
        loop {
            let Some(tok) = self.next_token() else {
                return Ok(false);
            };
            if tok == ">" && last == ">" {
                return Ok(true);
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
            // Nine bytes after the white space say whether it does: a token read there can be as
            // long as the rest of the document.
            let mut check = SliceTokenizer::new(self.data, stream_end, self.scans);
            if check.take_keyword(b"endstream") {
                self.pos = check.pos();
                return Ok(PdfStream::new(dict, self.data[stream_start..stream_end].to_vec()));
            }
        }

        // Fallback: the stream ends at the next `endstream` (PdfStream::extractStream). Without
        // one, PHP keeps the object and fails when the bytes are asked for.
        let Some(end) = self.scans.find_endstream(self.data, stream_start) else {
            self.pos = stream_start;
            return Ok(PdfStream::unextractable(dict));
        };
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

/// The object and generation number of an `N G obj` or `N G R` head, as PHP casts them.
fn object_head(n: i64, g: i64, what: &str) -> Result<(u32, u16)> {
    let obj_num =
        u32::try_from(n).map_err(|_| PdfError::Parser(format!("{what} number out of range: {n}")))?;
    let gen_num =
        u16::try_from(g).map_err(|_| PdfError::Parser(format!("{what} generation out of range: {g}")))?;
    Ok((obj_num, gen_num))
}

/// Parses a numeric token as PHP's `is_numeric()` does: an optional sign, digits with an optional
/// fraction, and an optional exponent. A token without fraction or exponent that fits an integer
/// is an integer; every other numeric token is a real.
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
    // PHP keeps an infinite value for an exponent too large to represent.
    tok.parse::<f64>().ok().map(PdfValue::Real)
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

#[test]
fn repeated_compressed_bytes() -> Result<()> {
    let memo = StreamScanMemo::default();
    let data = b" %note\n 42 0 obj";
    assert_eq!(
        SliceTokenizer::new(data, 0, &memo).xref_start(),
        SliceTokenizer::new(data, 7, &memo).xref_start()
    );
    let limits = ParserLimits::default().with_max_repeated_compressed_bytes(3);
    memo.repeat(3, &limits)?;
    assert!(StreamScanMemo::sharing(&memo).repeat(1, &limits).is_err());
    Ok(())
}
