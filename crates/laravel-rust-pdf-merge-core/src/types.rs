//! PDF value types and string/name escaping helpers.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/Type/*`.

use std::collections::HashMap;
use std::rc::Rc;

use crate::error::{PdfError, Result};

/// A PDF object value (`PdfType` hierarchy in `setasign/fpdi`).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum PdfValue {
    /// PDF `null` object (`PdfNull`).
    Null,
    /// PDF boolean object (`PdfBoolean`).
    Boolean(bool),
    /// PDF integer numeric value (`PdfNumeric`).
    Integer(i64),
    /// PDF real numeric value (`PdfNumeric`).
    Real(f64),
    /// PDF name without the leading `/` (`PdfName`).
    Name(String),
    /// PDF literal string raw content between `(` and `)` (`PdfString`).
    LiteralString(Vec<u8>),
    /// PDF hexadecimal string raw content between `<` and `>` (`PdfHexString`).
    HexString(String),
    /// PDF array (`PdfArray`).
    Array(PdfArray),
    /// PDF dictionary (`PdfDictionary`).
    Dictionary(PdfDictionary),
    /// PDF stream (`PdfStream`).
    Stream(PdfStream),
    /// PDF indirect object reference `N G R` (`PdfIndirectObjectReference`).
    IndirectRef(PdfIndirectRef),
    /// PDF indirect object definition `N G obj ... endobj` (`PdfIndirectObject`).
    IndirectObject(Box<PdfIndirectObject>),
    /// Bare PDF keyword/token (`PdfToken`).
    Token(String),
}

impl PdfValue {
    /// Returns this value as an `f64` if it is an integer or real (`PdfNumeric::ensure`).
    pub fn as_f64(&self) -> Result<f64> {
        match self {
            Self::Integer(v) => Ok(*v as f64),
            Self::Real(v) => Ok(*v),
            _ => Err(PdfError::Type("numeric value expected".to_owned())),
        }
    }

    /// Returns this value as an `i64` if it is numeric, as PHP's `(int)` cast does: an integer as it
    /// is, a real truncated toward zero (`PdfNumeric` in PHP holds an `int` or a `float`).
    pub fn as_i64(&self) -> Result<i64> {
        match self {
            Self::Integer(v) => Ok(*v),
            Self::Real(v) if v.is_finite() && *v >= i64::MIN as f64 && *v <= i64::MAX as f64 => Ok(*v as i64),
            _ => Err(PdfError::Type("integer value expected".to_owned())),
        }
    }

    /// Returns this value as a `&PdfDictionary` (`PdfDictionary::ensure`).
    pub fn as_dict(&self) -> Result<&PdfDictionary> {
        match self {
            Self::Dictionary(d) => Ok(d),
            _ => Err(PdfError::Type("dictionary value expected".to_owned())),
        }
    }

    /// Returns this value as a mutable `&mut PdfDictionary`.
    pub fn as_dict_mut(&mut self) -> Result<&mut PdfDictionary> {
        match self {
            Self::Dictionary(d) => Ok(d),
            _ => Err(PdfError::Type("dictionary value expected".to_owned())),
        }
    }

    /// Returns this value as a `&[PdfValue]` if it is an array (`PdfArray::ensure`).
    pub fn as_array(&self) -> Result<&[PdfValue]> {
        match self {
            Self::Array(a) => Ok(a),
            _ => Err(PdfError::Type("array value expected".to_owned())),
        }
    }

    /// Returns this value as a `&str` if it is a PDF name (`PdfName::ensure`).
    pub fn as_name(&self) -> Result<&str> {
        match self {
            Self::Name(s) => Ok(s),
            _ => Err(PdfError::Type("name value expected".to_owned())),
        }
    }

    /// Returns this value as a `&PdfStream` (`PdfStream::ensure`).
    pub fn as_stream(&self) -> Result<&PdfStream> {
        match self {
            Self::Stream(s) => Ok(s),
            _ => Err(PdfError::Type("stream value expected".to_owned())),
        }
    }

    /// Returns this value as a `PdfIndirectRef` (`PdfIndirectObjectReference::ensure`).
    pub fn as_indirect_ref(&self) -> Result<PdfIndirectRef> {
        match self {
            Self::IndirectRef(r) => Ok(*r),
            _ => Err(PdfError::Type("indirect object reference expected".to_owned())),
        }
    }

    /// Returns true if this value is `PdfValue::Null`.
    #[must_use]
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

/// Number of entries from which a dictionary keeps an index of its keys, so that lookups do not
/// scan every entry (`PdfDictionary::create` in PHP relies on the array hash table).
const INDEXED_FROM: usize = 16;

/// The entries of a dictionary or the items of an array.
///
/// A clone shares them, and the first change on either side copies them, so that clones stay
/// independent values. Pages that inherit one large dictionary, or share one large array or
/// stream, then hold it once, as PHP's objects and copy-on-write arrays do: a deep copy per page
/// would let a small document grow with pages times the size of what they share.
#[derive(Clone)]
struct Shared<T>(Rc<T>);

impl<T: Default> Default for Shared<T> {
    fn default() -> Self {
        Self(Rc::new(T::default()))
    }
}

impl<T: Clone> Shared<T> {
    /// The entries for change: a copy, once, while another clone holds them.
    fn make_mut(&mut self) -> &mut T {
        Rc::make_mut(&mut self.0)
    }
}

impl<T> std::ops::Deref for Shared<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// A PDF array (`PdfArray` in PHP).
///
/// A clone shares the items; the first change on either side copies them, as [`PdfDictionary`]
/// does with its entries.
#[derive(Clone, Default)]
pub struct PdfArray(Shared<Vec<PdfValue>>);

impl std::fmt::Debug for PdfArray {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl PartialEq for PdfArray {
    fn eq(&self, other: &Self) -> bool {
        self.as_ref() == other.as_ref()
    }
}

impl std::ops::Deref for PdfArray {
    type Target = [PdfValue];

    fn deref(&self) -> &[PdfValue] {
        &self.0
    }
}

impl std::ops::DerefMut for PdfArray {
    fn deref_mut(&mut self) -> &mut [PdfValue] {
        self.0.make_mut()
    }
}

impl From<Vec<PdfValue>> for PdfArray {
    fn from(items: Vec<PdfValue>) -> Self {
        Self(Shared(Rc::new(items)))
    }
}

impl FromIterator<PdfValue> for PdfArray {
    fn from_iter<I: IntoIterator<Item = PdfValue>>(items: I) -> Self {
        Vec::from_iter(items).into()
    }
}

impl PdfArray {
    /// Creates an empty array.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an item.
    pub fn push(&mut self, value: PdfValue) {
        self.0.make_mut().push(value);
    }

    /// A copy of the items that no other array shares.
    #[must_use]
    pub fn to_vec(&self) -> Vec<PdfValue> {
        Vec::from(self.as_ref())
    }
}

/// An ordered PDF dictionary mapping name keys (without leading `/`) to [`PdfValue`].
///
/// Keys are unique: inserting an existing key replaces its value and keeps its position, as an
/// assignment to an existing key does in PHP. A clone shares the entries; the first change on
/// either side copies them, so that clones stay independent values.
#[derive(Clone, Default)]
pub struct PdfDictionary {
    entries: Shared<DictionaryEntries>,
}

#[derive(Clone, Default)]
struct DictionaryEntries {
    items: Vec<(String, PdfValue)>,
    /// Position of each key in `items`; kept from `INDEXED_FROM` entries on.
    index: Option<HashMap<String, usize>>,
}

impl std::fmt::Debug for PdfDictionary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(self.entries.items.iter().map(|(k, v)| (k, v)))
            .finish()
    }
}

impl PartialEq for PdfDictionary {
    fn eq(&self, other: &Self) -> bool {
        self.entries.items == other.entries.items
    }
}

impl PdfDictionary {
    /// Creates an empty dictionary.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Shared::default(),
        }
    }

    /// Creates a dictionary from a vector of `(key, value)` pairs.
    #[must_use]
    pub fn from_entries(entries: Vec<(String, PdfValue)>) -> Self {
        let mut dict = Self::new();
        for (k, v) in entries {
            dict.insert(k, v);
        }
        dict
    }

    /// Position of `key` in the entries, if it is present.
    pub(crate) fn position(&self, key: &str) -> Option<usize> {
        match &self.entries.index {
            Some(index) => index.get(key).copied(),
            None => self.entries.items.iter().position(|(k, _)| k == key),
        }
    }

    fn build_index(&mut self) {
        let entries = self.entries.make_mut();
        entries.index = Some(
            entries
                .items
                .iter()
                .enumerate()
                .map(|(i, (k, _))| (k.clone(), i))
                .collect(),
        );
    }

    /// Looks up a key, returning `None` if absent (`PdfDictionary::get` in PHP).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&PdfValue> {
        self.position(key).map(|i| &self.entries.items[i].1)
    }

    /// Returns true if the key is present.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.position(key).is_some()
    }

    /// Inserts or replaces an entry, preserving order for existing keys.
    pub fn insert(&mut self, key: impl Into<String>, value: PdfValue) {
        let key = key.into();
        if let Some(pos) = self.position(&key) {
            self.entries.make_mut().items[pos].1 = value;
            return;
        }
        if self.entries.index.is_none() && self.entries.items.len() >= INDEXED_FROM {
            self.build_index();
        }
        let entries = self.entries.make_mut();
        if let Some(index) = &mut entries.index {
            index.insert(key.clone(), entries.items.len());
        }
        entries.items.push((key, value));
    }

    /// Removes a key if present and returns its value.
    pub fn remove(&mut self, key: &str) -> Option<PdfValue> {
        let pos = self.position(key)?;
        let entries = self.entries.make_mut();
        let value = entries.items.remove(pos).1;
        if let Some(index) = &mut entries.index {
            for position in index.values_mut() {
                if *position > pos {
                    *position -= 1;
                }
            }
            index.remove(key);
        }
        Some(value)
    }

    /// The `(key, value)` pair at `index`, as [`Self::position`] numbers them.
    pub(crate) fn entry(&self, index: usize) -> (&str, &PdfValue) {
        let (key, value) = &self.entries.items[index];
        (key.as_str(), value)
    }

    /// Iterates over `(key, value)` pairs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &PdfValue)> {
        self.entries.items.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Mutably iterates over `(key, value)` pairs in insertion order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&str, &mut PdfValue)> {
        self.entries
            .make_mut()
            .items
            .iter_mut()
            .map(|(k, v)| (k.as_str(), v))
    }

    /// Number of entries in the dictionary.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.items.len()
    }

    /// Returns true if the dictionary has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.items.is_empty()
    }
}

/// An indirect object reference `object_number generation R` (`PdfIndirectObjectReference`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PdfIndirectRef {
    /// Indirect object number.
    pub object_number: u32,
    /// Indirect object generation number.
    pub generation: u16,
}

impl PdfIndirectRef {
    /// Creates a new indirect object reference.
    #[must_use]
    pub const fn new(object_number: u32, generation: u16) -> Self {
        Self {
            object_number,
            generation,
        }
    }
}

/// An indirect object definition `N G obj <value> endobj` (`PdfIndirectObject`).
#[derive(Debug, Clone, PartialEq)]
pub struct PdfIndirectObject {
    /// Indirect object number.
    pub object_number: u32,
    /// Indirect object generation number.
    pub generation: u16,
    /// Contained PDF value.
    pub value: PdfValue,
}

impl PdfIndirectObject {
    /// Creates a new indirect object.
    #[must_use]
    pub fn new(object_number: u32, generation: u16, value: PdfValue) -> Self {
        Self {
            object_number,
            generation,
            value,
        }
    }
}

/// A PDF stream consisting of a stream dictionary and raw (possibly filtered) bytes (`PdfStream`).
///
/// FPDI reads the bytes of a stream only when they are asked for, so an object whose `endstream`
/// is missing is read like any other; the error comes when its bytes are requested.
#[derive(Debug, Clone)]
pub struct PdfStream {
    /// Stream dictionary containing `/Length`, optional `/Filter`, `/DecodeParms`, etc.
    pub dict: PdfDictionary,
    /// Raw stream bytes as stored between `stream` and `endstream`.
    pub data: Vec<u8>,
    /// The document has no `endstream` for this stream, so `data` could not be read.
    unextractable: bool,
    /// Whether this stream or any clone has been decoded.
    decodes: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl PartialEq for PdfStream {
    fn eq(&self, other: &Self) -> bool {
        self.dict == other.dict && self.data == other.data && self.unextractable == other.unextractable
    }
}

impl PdfStream {
    /// Creates a new PDF stream from a dictionary and raw bytes.
    #[must_use]
    pub fn new(dict: PdfDictionary, data: Vec<u8>) -> Self {
        Self {
            dict,
            data,
            unextractable: false,
            decodes: Default::default(),
        }
    }

    /// Notes that the bytes are about to be decoded once more; whether they were decoded before.
    pub(crate) fn note_decode(&self) -> bool {
        self.decodes.swap(true, std::sync::atomic::Ordering::Relaxed)
    }

    /// A stream whose bytes cannot be read because the document has no `endstream` for it.
    pub(crate) fn unextractable(dict: PdfDictionary) -> Self {
        Self {
            dict,
            data: Vec::new(),
            unextractable: true,
            decodes: Default::default(),
        }
    }

    /// Whether the document has no `endstream` for this stream, so its bytes cannot be read.
    pub(crate) const fn is_unextractable(&self) -> bool {
        self.unextractable
    }

    /// The raw stream bytes, or the error `PdfStream::getStream` raises in PHP.
    pub(crate) fn raw(&self) -> Result<&[u8]> {
        if self.unextractable {
            return Err(PdfError::Type("cannot extract stream".to_owned()));
        }
        Ok(&self.data)
    }

    /// Returns the raw (encoded) stream bytes (`PdfStream::getStream`): empty when they could not be read.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Returns the list of filter names declared on this stream (`PdfStream::getFilters`).
    #[must_use]
    pub fn filters(&self) -> Vec<String> {
        match self.dict.get("Filter") {
            None | Some(PdfValue::Null) => Vec::new(),
            Some(PdfValue::Name(n)) => vec![n.clone()],
            Some(PdfValue::Array(items)) => items
                .iter()
                .filter_map(|v| match v {
                    PdfValue::Name(n) => Some(n.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// Escapes special bytes in a PDF literal string (`PdfString::escape` in PHP).
#[must_use]
pub fn escape_pdf_string(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        match b {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b')' => out.extend_from_slice(b"\\)"),
            b'(' => out.extend_from_slice(b"\\("),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            _ => out.push(b),
        }
    }
    out
}

/// Unescapes escape sequences and octal codes in a PDF literal string (`PdfString::unescape` in PHP).
#[must_use]
pub fn unescape_pdf_string(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();

    while i < n {
        if input[i] != b'\\' {
            out.push(input[i]);
            i += 1;
            continue;
        }
        if i + 1 >= n {
            break;
        }
        i += 1;
        match input[i] {
            b')' | b'(' | b'\\' => {
                out.push(input[i]);
                i += 1;
            }
            b'f' => {
                out.push(0x0C);
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b't' => {
                out.push(0x09);
                i += 1;
            }
            b'r' => {
                out.push(0x0D);
                i += 1;
            }
            b'n' => {
                out.push(0x0A);
                i += 1;
            }
            b'\r' => {
                i += 1;
                if i < n && input[i] == b'\n' {
                    i += 1;
                }
            }
            b'\n' => {
                i += 1;
            }
            b'0'..=b'9' => {
                // Up to three digits, then PHP's `octdec` and `chr`: a digit above 7 counts for
                // nothing, and the value is cut to a byte.
                let end = (i + 3).min(n);
                let taken = input[i..end]
                    .iter()
                    .take_while(|byte| byte.is_ascii_digit())
                    .count();
                let mut val = 0u32;
                for &digit in &input[i..i + taken] {
                    if digit <= b'7' {
                        val = val * 8 + u32::from(digit - b'0');
                    }
                }
                i += taken;
                out.push((val & 0xFF) as u8);
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    out
}

/// Escapes special bytes in a PDF name using `#xx` hex escapes (`PdfName::escape` in PHP).
#[must_use]
pub fn escape_pdf_name(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b <= 0x21
            || b >= 0x7E
            || matches!(
                b,
                b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%' | b'#'
            )
        {
            out.push('#');
            out.push_str(&format!("{b:02x}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Unescapes `#XX` hex sequences in a PDF name (`PdfName::unescape` in PHP).
#[must_use]
pub fn unescape_pdf_name(value: &str) -> String {
    if !value.contains('#') {
        return value.to_owned();
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::unescape_pdf_string;

    #[test]
    fn an_octal_escape_is_read_as_fpdi_reads_it() {
        // The bytes FPDI 2.6.12 gives, measured with PHP 8.5.12: up to three digits, and a digit
        // above 7 counts for nothing.
        for (text, bytes) in [
            (r"\8", &b"\x00"[..]),
            (r"\9", &b"\x00"[..]),
            (r"\18", &b"\x01"[..]),
            (r"\128", &b"\x0A"[..]),
            (r"\90", &b"\x00"[..]),
            (r"\912", &b"\x0A"[..]),
            (r"\400", &b"\x00"[..]),
            (r"\777", &b"\xFF"[..]),
            (r"\53", &b"\x2B"[..]),
            (r"\1234", &b"S4"[..]),
            (r"\x41", &b"x41"[..]),
            (r"\41x", &b"!x"[..]),
        ] {
            assert_eq!(unescape_pdf_string(text.as_bytes()), bytes, "{text:?}");
        }
    }
}

#[test]
fn stream_clone_tracks_reads() {
    let stream = PdfStream::new(PdfDictionary::default(), Vec::new());
    let copy = stream.clone();
    assert!(!stream.note_decode());
    assert!(copy.note_decode());
}
