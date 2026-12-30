//! PDF stream filters with bounded output size limits.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/Filter/*`,
//! extended with TIFF/PNG predictor decoding for PDF 1.5+ cross-reference and object streams.

use std::io::Read;

use flate2::read::{DeflateDecoder, ZlibDecoder};

use crate::error::{PdfError, Result};
use crate::limits::ParserLimits;
use crate::tokenizer::{StreamScanMemo, check_bytes_covered};
use crate::types::{PdfDictionary, PdfValue, hex_nibble};

/// Decodes a `FlateDecode` (`/FlateDecode` or `/Fl`) compressed stream (`Flate::decode` in PHP).
///
/// Enforces `max_bytes` while inflating so zlib bombs are rejected without unbounded allocation.
pub fn decode_flate(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    decode_flate_counted(data, max_bytes, &mut 0, |_| Ok(()))
}

/// [`decode_flate`], adding to `produced` what each attempt decodes before it ends, also when it
/// fails: a decoder that fails after making its output costs the same as one that does not.
fn decode_flate_counted(
    data: &[u8],
    max_bytes: usize,
    produced: &mut u64,
    retry: impl Fn(u64) -> Result<()>,
) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }

    // Primary path: standard zlib stream (RFC 1950)
    match read_bounded(ZlibDecoder::new(data), max_bytes, produced) {
        Ok(out) => return Ok(out),
        Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
        Err(_) => {}
    }

    // Fallback 1: FPDI puts a gzip header in front of the data. Its last two bytes are the zlib
    // header of the data, so what follows is read as a deflate stream, and whatever was decoded
    // before an error is kept: a stream without its checksum yields its content this way.
    if data.len() > 2 {
        retry(*produced)?;
        match read_partial(DeflateDecoder::new(&data[2..]), max_bytes, produced) {
            Ok(out) if !out.is_empty() => return Ok(out),
            Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
            _ => {}
        }

        // Fallback 2: the same deflate stream, this time complete (matching FPDI's `gzinflate`).
        retry(*produced)?;
        match read_bounded(DeflateDecoder::new(&data[2..]), max_bytes, produced) {
            Ok(out) => return Ok(out),
            Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
            Err(_) => {}
        }
    }

    Err(PdfError::Filter(
        "error while decompressing FlateDecode stream".to_owned(),
    ))
}

/// Reads what the decoder gives before it fails or runs out of input; only the size limit is an error.
fn read_partial<R: Read>(mut reader: R, max_bytes: usize, produced: &mut u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    while let Ok(n) = reader.read(&mut buf) {
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            *produced = produced.saturating_add(out.len() as u64);
            return Err(PdfError::LimitExceeded(format!(
                "decompressed stream exceeds maximum size of {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    *produced = produced.saturating_add(out.len() as u64);
    Ok(out)
}

/// Reads a whole stream. What was read before an error is added to `produced` with the rest.
fn read_bounded<R: Read>(reader: R, max_bytes: usize, produced: &mut u64) -> Result<Vec<u8>> {
    let limit = max_bytes.saturating_add(1) as u64;
    let mut limited = reader.take(limit);
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];

    loop {
        let n = match limited.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                *produced = produced.saturating_add(out.len() as u64);
                return Err(PdfError::Filter(format!("deflate stream error: {e}")));
            }
        };
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            *produced = produced.saturating_add(out.len() as u64);
            return Err(PdfError::LimitExceeded(format!(
                "decompressed stream exceeds maximum size of {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    *produced = produced.saturating_add(out.len() as u64);
    Ok(out)
}

/// Decodes an `LZWDecode` (`/LZWDecode` or `/LZW`) stream (`Lzw::decode` in PHP).
///
/// Enforces `max_bytes` on every emitted sequence to guard against LZW expansion bombs.
pub fn decode_lzw(data: &[u8], early_change: bool, max_bytes: usize) -> Result<Vec<u8>> {
    decode_lzw_counted(data, early_change, max_bytes, &mut 0)
}

/// [`decode_lzw`], adding to `produced` what it decodes, also when a code stops it.
fn decode_lzw_counted(
    data: &[u8],
    early_change: bool,
    max_bytes: usize,
    produced: &mut u64,
) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() >= 2 && data[0] == 0x00 && data[1] == 0x01 {
        return Err(PdfError::Filter("LZW flavour not supported".to_owned()));
    }

    let mut table: Vec<Vec<u8>> = init_lzw_table();
    let mut bits_to_get: u32 = 9;
    let mut byte_ptr: usize = 0;
    let mut next_data: u32 = 0;
    let mut next_bits: u32 = 0;
    let mut prev_code: Option<usize> = None;
    let mut out = Vec::new();

    let early_offset: usize = usize::from(early_change);

    while let Some(code) = next_lzw_code(data, &mut byte_ptr, &mut next_data, &mut next_bits, bits_to_get)
        && code != 257
    {
        if code == 256 {
            // A clear code drops every entry above the first 258. Their buffers go with them,
            // which costs nothing when clear codes follow each other.
            table.truncate(258);
            bits_to_get = 9;
            prev_code = None;
            continue;
        }

        let entry: Vec<u8> = match prev_code {
            None => {
                if code >= table.len() {
                    return Err(PdfError::Filter(format!("invalid initial LZW code: {code}")));
                }
                table[code].clone()
            }
            Some(prev) => {
                if code < table.len() {
                    let s = table[code].clone();
                    if let Some(&first_byte) = s.first()
                        && table.len() < 4096
                    {
                        let mut combined = table[prev].clone();
                        combined.push(first_byte);
                        table.push(combined);
                        update_lzw_width(table.len(), early_offset, &mut bits_to_get);
                    }
                    s
                } else if code == table.len() {
                    let mut s = table[prev].clone();
                    let first_byte = *s
                        .first()
                        .ok_or_else(|| PdfError::Filter("empty LZW table entry".to_owned()))?;
                    s.push(first_byte);
                    if table.len() < 4096 {
                        table.push(s.clone());
                        update_lzw_width(table.len(), early_offset, &mut bits_to_get);
                    }
                    s
                } else {
                    return Err(PdfError::Filter(format!(
                        "out-of-range LZW code {code} (table len {})",
                        table.len()
                    )));
                }
            }
        };

        if out.len().saturating_add(entry.len()) > max_bytes {
            *produced = produced.saturating_add((out.len() + entry.len()) as u64);
            return Err(PdfError::LimitExceeded(format!(
                "LZW decoded stream exceeds maximum size of {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&entry);
        *produced = produced.saturating_add(entry.len() as u64);
        prev_code = Some(code);
    }

    Ok(out)
}

fn init_lzw_table() -> Vec<Vec<u8>> {
    let mut table = Vec::with_capacity(512);
    for i in 0..=255u8 {
        table.push(vec![i]);
    }
    // Reserve slots 256 (Clear) and 257 (EOD)
    table.push(Vec::new());
    table.push(Vec::new());
    table
}

fn update_lzw_width(table_len: usize, early_offset: usize, bits_to_get: &mut u32) {
    if table_len == 512 - early_offset {
        *bits_to_get = 10;
    } else if table_len == 1024 - early_offset {
        *bits_to_get = 11;
    } else if table_len == 2048 - early_offset {
        *bits_to_get = 12;
    }
}

fn next_lzw_code(
    data: &[u8],
    byte_ptr: &mut usize,
    next_data: &mut u32,
    next_bits: &mut u32,
    bits_to_get: u32,
) -> Option<usize> {
    // As in PHP, a byte missing at the very end reads as zero.
    if *byte_ptr >= data.len() {
        return None;
    }
    *next_data = (*next_data << 8) | u32::from(data[*byte_ptr]);
    *byte_ptr += 1;
    *next_bits += 8;
    if *next_bits < bits_to_get {
        let byte = data.get(*byte_ptr).copied().unwrap_or(0);
        *byte_ptr += 1;
        *next_data = (*next_data << 8) | u32::from(byte);
        *next_bits += 8;
    }
    let code = (*next_data >> (*next_bits - bits_to_get)) & ((1u32 << bits_to_get) - 1);
    *next_bits -= bits_to_get;
    *next_data &= (1u32 << *next_bits).wrapping_sub(1);
    Some(code as usize)
}

/// Decodes an `ASCII85Decode` (`/ASCII85Decode` or `/A85`) stream (`Ascii85::decode` in PHP).
pub fn decode_ascii85(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    decode_ascii85_counted(data, max_bytes, &mut 0)
}

/// [`decode_ascii85`], adding to `produced` what it decodes, also when a character stops it.
fn decode_ascii85_counted(data: &[u8], max_bytes: usize, produced: &mut u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let result = decode_ascii85_into(data, max_bytes, &mut out);
    *produced = produced.saturating_add(out.len() as u64);
    result?;
    Ok(out)
}

fn decode_ascii85_into(data: &[u8], max_bytes: usize, out: &mut Vec<u8>) -> Result<()> {
    let filtered: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();

    let mut state: usize = 0;
    let mut chn = [0u64; 5];
    let mut k = 0;
    let len = filtered.len();

    while k < len {
        let ch = filtered[k];

        // Optional leading `<~`
        if k == 0 && ch == b'<' && k + 1 < len && filtered[k + 1] == b'~' {
            k += 2;
            continue;
        }

        // End marker `~>`
        if ch == b'~' && k + 1 < len && filtered[k + 1] == b'>' {
            break;
        }

        if ch == b'z' && state == 0 {
            if out.len().saturating_add(4) > max_bytes {
                return Err(PdfError::LimitExceeded(format!(
                    "ASCII85 decoded stream exceeds maximum size of {max_bytes} bytes"
                )));
            }
            out.extend_from_slice(&[0, 0, 0, 0]);
            k += 1;
            continue;
        }

        if !(b'!'..=b'u').contains(&ch) {
            return Err(PdfError::Filter(
                "illegal character found while ASCII85 decoding".to_owned(),
            ));
        }

        chn[state] = u64::from(ch - b'!');
        state += 1;

        if state == 5 {
            state = 0;
            let mut r: u64 = 0;
            for digit in chn {
                r = r * 85 + digit;
            }
            if r > u64::from(u32::MAX) {
                return Err(PdfError::Filter("ASCII85 tuple overflow".to_owned()));
            }
            if out.len().saturating_add(4) > max_bytes {
                return Err(PdfError::LimitExceeded(format!(
                    "ASCII85 decoded stream exceeds maximum size of {max_bytes} bytes"
                )));
            }
            let bytes = (r as u32).to_be_bytes();
            out.extend_from_slice(&bytes);
        }

        k += 1;
    }

    match state {
        0 => {}
        1 => {
            return Err(PdfError::Filter(
                "illegal length while ASCII85 decoding".to_owned(),
            ));
        }
        2 => {
            let r = chn[0] * 85 * 85 * 85 * 85 + (chn[1] + 1) * 85 * 85 * 85;
            if out.len().saturating_add(1) > max_bytes {
                return Err(PdfError::LimitExceeded(format!(
                    "ASCII85 decoded stream exceeds maximum size of {max_bytes} bytes"
                )));
            }
            out.push(((r >> 24) & 0xFF) as u8);
        }
        3 => {
            let r = chn[0] * 85 * 85 * 85 * 85 + chn[1] * 85 * 85 * 85 + (chn[2] + 1) * 85 * 85;
            if out.len().saturating_add(2) > max_bytes {
                return Err(PdfError::LimitExceeded(format!(
                    "ASCII85 decoded stream exceeds maximum size of {max_bytes} bytes"
                )));
            }
            out.push(((r >> 24) & 0xFF) as u8);
            out.push(((r >> 16) & 0xFF) as u8);
        }
        4 => {
            let r = chn[0] * 85 * 85 * 85 * 85 + chn[1] * 85 * 85 * 85 + chn[2] * 85 * 85 + (chn[3] + 1) * 85;
            if out.len().saturating_add(3) > max_bytes {
                return Err(PdfError::LimitExceeded(format!(
                    "ASCII85 decoded stream exceeds maximum size of {max_bytes} bytes"
                )));
            }
            out.push(((r >> 24) & 0xFF) as u8);
            out.push(((r >> 16) & 0xFF) as u8);
            out.push(((r >> 8) & 0xFF) as u8);
        }
        _ => {}
    }

    Ok(())
}

/// Decodes an `ASCIIHexDecode` (`/ASCIIHexDecode` or `/AHx`) stream (`AsciiHex::decode` in PHP).
pub fn decode_ascii_hex(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    decode_ascii_hex_counted(data, max_bytes, &mut 0)
}

/// [`decode_ascii_hex`], adding to `produced` what it decodes, also when it stops early.
fn decode_ascii_hex_counted(data: &[u8], max_bytes: usize, produced: &mut u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let result = decode_ascii_hex_into(data, max_bytes, &mut out);
    *produced = produced.saturating_add(out.len() as u64);
    result?;
    Ok(out)
}

fn decode_ascii_hex_into(data: &[u8], max_bytes: usize, out: &mut Vec<u8>) -> Result<()> {
    // Stop at trailing '>' (matching PHP's rtrim + hex extraction)
    let end = data.iter().position(|&b| b == b'>').unwrap_or(data.len());
    let mut high: Option<u8> = None;

    for &b in &data[..end] {
        if let Some(nib) = hex_nibble(b) {
            if let Some(hi) = high.take() {
                if out.len().saturating_add(1) > max_bytes {
                    return Err(PdfError::LimitExceeded(format!(
                        "ASCIIHex decoded stream exceeds maximum size of {max_bytes} bytes"
                    )));
                }
                out.push((hi << 4) | nib);
            } else {
                high = Some(nib);
            }
        }
    }

    if let Some(hi) = high {
        if out.len().saturating_add(1) > max_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "ASCIIHex decoded stream exceeds maximum size of {max_bytes} bytes"
            )));
        }
        out.push(hi << 4);
    }

    Ok(())
}

/// Encodes bytes as lowercase hexadecimal (`AsciiHex::encode` in PHP).
#[must_use]
pub fn encode_ascii_hex(data: &[u8], leave_eod: bool) -> String {
    let mut out = String::with_capacity(data.len() * 2 + usize::from(!leave_eod));
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    if !leave_eod {
        out.push('>');
    }
    out
}

/// Largest `/Columns` a predictor accepts.
const MAX_PREDICTOR_COLUMNS: usize = 1 << 24;
/// Largest `/Colors` a predictor accepts.
const MAX_PREDICTOR_COLORS: usize = 64;

/// Decodes TIFF (predictor 2) or PNG (predictors 10-15) stream predictors.
///
/// Takes 1, 2, 4, 8 or 16 bits per component; `/Colors` up to 64 and `/Columns` up to 16,777,216.
pub fn decode_predictor(
    data: &[u8],
    predictor: i64,
    colors: usize,
    bits_per_component: usize,
    columns: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    decode_predictor_counted(
        data,
        predictor,
        colors,
        bits_per_component,
        columns,
        max_bytes,
        &mut 0,
    )
}

/// [`decode_predictor`], adding to `produced` the rows it makes, also when one stops it.
fn decode_predictor_counted(
    data: &[u8],
    predictor: i64,
    colors: usize,
    bits_per_component: usize,
    columns: usize,
    max_bytes: usize,
    produced: &mut u64,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let result = decode_predictor_into(
        data,
        predictor,
        colors,
        bits_per_component,
        columns,
        max_bytes,
        &mut out,
    );
    *produced = produced.saturating_add(out.len() as u64);
    result?;
    Ok(out)
}

fn decode_predictor_into(
    data: &[u8],
    predictor: i64,
    colors: usize,
    bits_per_component: usize,
    columns: usize,
    max_bytes: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    if predictor <= 1 {
        *out = data.to_vec();
        return Ok(());
    }
    if colors == 0 || colors > MAX_PREDICTOR_COLORS || columns == 0 || columns > MAX_PREDICTOR_COLUMNS {
        return Err(PdfError::Filter(format!(
            "invalid predictor parameters (colors={colors}, columns={columns})"
        )));
    }
    if !matches!(bits_per_component, 1 | 2 | 4 | 8 | 16) {
        return Err(PdfError::Filter(format!(
            "unsupported BitsPerComponent {bits_per_component}"
        )));
    }

    let bytes_per_pixel = (colors * bits_per_component).div_ceil(8);
    let row_bytes = (columns * colors * bits_per_component).div_ceil(8);

    if predictor == 2 {
        // TIFF Predictor 2: horizontal differencing over 8-bit or 16-bit samples.
        if bits_per_component != 8 && bits_per_component != 16 {
            return Err(PdfError::Filter(format!(
                "TIFF predictor with {bits_per_component} bits per component is not supported"
            )));
        }
        if data.len() > max_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "predictor output exceeds maximum size of {max_bytes} bytes"
            )));
        }
        *out = data.to_vec();
        for row in out.chunks_mut(row_bytes) {
            if bits_per_component == 8 {
                for i in bytes_per_pixel..row.len() {
                    row[i] = row[i].wrapping_add(row[i - bytes_per_pixel]);
                }
            } else {
                let stride = bytes_per_pixel;
                let mut i = stride;
                while i + 1 < row.len() {
                    let current = u16::from_be_bytes([row[i], row[i + 1]]);
                    let previous = u16::from_be_bytes([row[i - stride], row[i - stride + 1]]);
                    row[i..i + 2].copy_from_slice(&current.wrapping_add(previous).to_be_bytes());
                    i += 2;
                }
            }
        }
        return Ok(());
    }

    if (10..=15).contains(&predictor) {
        if data.is_empty() {
            return Ok(());
        }
        // Each row is a filter byte followed by `row_bytes` bytes; the last may be shorter.
        let stride = row_bytes + 1;
        let row_count = data.len().div_ceil(stride);
        let expected_out = row_count
            .checked_mul(row_bytes)
            .ok_or_else(|| PdfError::Filter("PNG predictor output size overflow".to_owned()))?;
        if expected_out > max_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "PNG predictor output exceeds maximum size of {max_bytes} bytes"
            )));
        }

        // A row buffer never needs more room than the data holds.
        let row_len = row_bytes.min(data.len());
        let mut prev_row = vec![0u8; row_len];
        let mut curr_row = vec![0u8; row_len];

        for chunk in data.chunks(stride) {
            if chunk.len() < 2 {
                break;
            }
            let filter_type = chunk[0];
            let raw = &chunk[1..];
            let actual_len = raw.len().min(row_bytes);

            for i in 0..actual_len {
                let x = raw[i];
                let a = if i >= bytes_per_pixel {
                    curr_row[i - bytes_per_pixel]
                } else {
                    0
                };
                let b = prev_row[i];
                let c = if i >= bytes_per_pixel {
                    prev_row[i - bytes_per_pixel]
                } else {
                    0
                };

                curr_row[i] = match filter_type {
                    0 => x,
                    1 => x.wrapping_add(a),
                    2 => x.wrapping_add(b),
                    3 => x.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                    4 => x.wrapping_add(paeth_predictor(a, b, c)),
                    other => {
                        return Err(PdfError::Filter(format!(
                            "unknown PNG predictor filter byte: {other}"
                        )));
                    }
                };
            }

            out.extend_from_slice(&curr_row[..actual_len]);
            prev_row[..actual_len].copy_from_slice(&curr_row[..actual_len]);
        }

        return Ok(());
    }

    Err(PdfError::Filter(format!(
        "unsupported stream predictor: {predictor}"
    )))
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Applies every filter declared in `dict` (`/Filter` and `/DecodeParms`) to `raw_data`
/// (`PdfStream::getUnfilteredStream`).
///
/// What decoding one stream adds to the bytes its document covered ([`decode_stream_filters_counted`]).
pub(crate) struct DecodeCost<'a> {
    /// The document's count of the bytes reading covered.
    pub(crate) scans: &'a StreamScanMemo,
    /// The size of the document, which the limit of that count grows with.
    pub(crate) input_bytes: usize,
    /// The raw bytes were read once before. The span of their object covered that read, so only
    /// this one is charged.
    pub(crate) raw_read_before: bool,
}

/// As in PHP, an indirect reference is neither resolved for `/Filter` nor for `/DecodeParms`:
/// such an entry is skipped. Charges what the filters produce to `decoded_bytes`, the count a
/// parser keeps of everything it decoded in one document against
/// [`ParserLimits::max_total_decompressed_bytes`]: what a decoder made before it failed, and
/// the bytes of a stream that has no filter and is copied as it is.
///
/// Every filter also charges the bytes it reads to the bytes the document covered, before it
/// runs and whatever it makes: the first one only when the raw bytes were read before.
pub(crate) fn decode_stream_filters_counted(
    raw_data: &[u8],
    dict: &PdfDictionary,
    limits: &ParserLimits,
    decoded_bytes: &mut u64,
    cost: DecodeCost<'_>,
) -> Result<Vec<u8>> {
    // The filters by position: FPDI skips an entry that is no name, but counts it when it
    // pairs the filters with their /DecodeParms.
    let filters: Vec<Option<&str>> = match dict.get("Filter") {
        None | Some(PdfValue::Null) => Vec::new(),
        Some(PdfValue::Name(name)) => vec![Some(name.as_str())],
        Some(PdfValue::Array(arr)) => arr
            .iter()
            .map(|v| match v {
                PdfValue::Name(n) => Some(n.as_str()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };

    if filters.is_empty() {
        *decoded_bytes = decoded_bytes.saturating_add(raw_data.len() as u64);
        check_decoded_total(decoded_bytes, limits)?;
        return Ok(raw_data.to_vec());
    }

    let decode_parms: Vec<Option<&PdfDictionary>> = match dict.get("DecodeParms") {
        None | Some(PdfValue::Null) => Vec::new(),
        Some(PdfValue::Dictionary(d)) => vec![Some(d)],
        Some(PdfValue::Array(arr)) => arr
            .iter()
            .map(|v| match v {
                PdfValue::Dictionary(d) => Some(d),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };

    // The first filter reads `raw_data`; each later one the output of the one before.
    let max_stream = limits.max_decompressed_stream_bytes;
    let mut current: Option<Vec<u8>> = None;
    for (idx, filter) in filters.iter().enumerate() {
        let Some(filter) = filter else {
            continue;
        };
        let parm = decode_parms.get(idx).copied().flatten();
        let input = current.as_deref().unwrap_or(raw_data);
        // The `Crypt` filter leaves its bytes as they are and reads none.
        if *filter != "Crypt" && (current.is_some() || cost.raw_read_before) {
            if current.is_none() {
                cost.scans.repeat(input.len(), limits)?;
            }
            cost.scans.cover(input.len());
            check_bytes_covered(cost.scans.covered(), cost.input_bytes, *decoded_bytes)?;
        }
        let mut next: Option<Vec<u8>> = None;
        match *filter {
            "FlateDecode" | "Fl" => {
                let mut decoded = decode_flate_counted(input, max_stream, decoded_bytes, |total| {
                    cost.scans.repeat(input.len(), limits)?;
                    cost.scans.cover(input.len());
                    check_bytes_covered(cost.scans.covered(), cost.input_bytes, total)
                })
                .map_err(|error| total_or_error(decoded_bytes, limits, error))?;
                if let Some(p) = parm
                    && let Some(predicted) =
                        apply_decode_parms(&decoded, p, max_stream, limits, decoded_bytes)?
                {
                    decoded = predicted;
                }
                next = Some(decoded);
            }
            "LZWDecode" | "LZW" => {
                let early_change = parm
                    .and_then(|p| p.get("EarlyChange"))
                    .and_then(|v| v.as_i64().ok())
                    != Some(0);
                let mut decoded = decode_lzw_counted(input, early_change, max_stream, decoded_bytes)
                    .map_err(|error| total_or_error(decoded_bytes, limits, error))?;
                if let Some(p) = parm
                    && let Some(predicted) =
                        apply_decode_parms(&decoded, p, max_stream, limits, decoded_bytes)?
                {
                    decoded = predicted;
                }
                next = Some(decoded);
            }
            "ASCII85Decode" | "A85" => {
                next = Some(
                    decode_ascii85_counted(input, max_stream, decoded_bytes)
                        .map_err(|error| total_or_error(decoded_bytes, limits, error))?,
                );
            }
            "ASCIIHexDecode" | "AHx" => {
                next = Some(
                    decode_ascii_hex_counted(input, max_stream, decoded_bytes)
                        .map_err(|error| total_or_error(decoded_bytes, limits, error))?,
                );
            }
            "Crypt" => {
                // As FPDI 2.6.12 handles it: the data is left as it is unless the filter is
                // "Identity", which it reports as unsupported.
                if parm
                    .and_then(|p| p.get("Name"))
                    .is_some_and(|name| matches!(name, PdfValue::Name(name) if name == "Identity"))
                {
                    return Err(PdfError::UnsupportedFilter(
                        "Crypt filter \"Identity\" is not implemented".to_owned(),
                    ));
                }
            }
            other => {
                return Err(PdfError::UnsupportedFilter(other.to_owned()));
            }
        }
        check_decoded_total(decoded_bytes, limits)?;
        if let Some(decoded) = next {
            current = Some(decoded);
        }
    }

    Ok(current.unwrap_or_else(|| raw_data.to_vec()))
}

/// `PdfError::LimitExceeded` once what the document decoded so far passes
/// [`ParserLimits::max_total_decompressed_bytes`].
pub(crate) fn check_decoded_total(decoded_bytes: &u64, limits: &ParserLimits) -> Result<()> {
    if *decoded_bytes > limits.max_total_decompressed_bytes as u64 {
        return Err(PdfError::LimitExceeded(format!(
            "decoded streams of this document exceed {} bytes in total",
            limits.max_total_decompressed_bytes
        )));
    }
    Ok(())
}

/// A decoder's own error, which a caller may pass over, unless what the document decoded so
/// far passes the total: then that is the error.
fn total_or_error(decoded_bytes: &u64, limits: &ParserLimits, error: PdfError) -> PdfError {
    if matches!(error, PdfError::LimitExceeded(_)) {
        return error;
    }
    check_decoded_total(decoded_bytes, limits).err().unwrap_or(error)
}

/// Applies every filter declared in `dict` (`/Filter` and `/DecodeParms`) to `raw_data`
/// (`PdfStream::getUnfilteredStream`).
pub fn decode_stream_filters(
    raw_data: &[u8],
    dict: &PdfDictionary,
    limits: &ParserLimits,
) -> Result<Vec<u8>> {
    let mut decoded_bytes = 0;
    let scans = StreamScanMemo::default();
    decode_stream_filters_counted(
        raw_data,
        dict,
        limits,
        &mut decoded_bytes,
        DecodeCost {
            scans: &scans,
            input_bytes: raw_data.len(),
            raw_read_before: false,
        },
    )
}

/// Applies the `/Predictor` of one `/DecodeParms` dictionary; returns `None` when there is none.
/// Charges what the predictor makes to `decoded_bytes`, also when a row stops it.
fn apply_decode_parms(
    data: &[u8],
    parm: &PdfDictionary,
    max_bytes: usize,
    limits: &ParserLimits,
    decoded_bytes: &mut u64,
) -> Result<Option<Vec<u8>>> {
    let predictor = parm.get("Predictor").and_then(|v| v.as_i64().ok()).unwrap_or(1);
    if predictor <= 1 {
        return Ok(None);
    }
    let colors = parm.get("Colors").and_then(|v| v.as_i64().ok()).unwrap_or(1);
    let bpc = parm
        .get("BitsPerComponent")
        .and_then(|v| v.as_i64().ok())
        .unwrap_or(8);
    let columns = parm.get("Columns").and_then(|v| v.as_i64().ok()).unwrap_or(1);

    if colors <= 0 || bpc <= 0 || columns <= 0 {
        return Err(PdfError::Filter("negative or zero DecodeParms values".to_owned()));
    }

    decode_predictor_counted(
        data,
        predictor,
        colors as usize,
        bpc as usize,
        columns as usize,
        max_bytes,
        decoded_bytes,
    )
    .map(Some)
    .map_err(|error| total_or_error(decoded_bytes, limits, error))
}

#[test]
fn flate_fallbacks() {
    let reads = std::cell::Cell::new(0);
    let result = decode_flate_counted(&[0, 0, 7], 1024, &mut 0, |_| {
        reads.set(reads.get() + 1);
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(reads.get(), 2);
}
