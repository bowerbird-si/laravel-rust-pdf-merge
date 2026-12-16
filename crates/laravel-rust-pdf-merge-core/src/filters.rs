//! PDF stream filters with bounded output size limits.
//!
//! Ported from `setasign/fpdi` v2.6.12 (MIT License), `src/PdfParser/Filter/*`,
//! extended with TIFF/PNG predictor decoding for PDF 1.5+ cross-reference and object streams.

use std::io::Read;

use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};

use crate::error::{PdfError, Result};
use crate::limits::ParserLimits;
use crate::types::{PdfDictionary, PdfValue, hex_nibble};

/// Decodes a `FlateDecode` (`/FlateDecode` or `/Fl`) compressed stream (`Flate::decode` in PHP).
///
/// Enforces `max_bytes` while inflating so zlib bombs are rejected without unbounded allocation.
pub fn decode_flate(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }

    // Primary path: standard zlib stream (RFC 1950)
    match read_bounded(ZlibDecoder::new(data), max_bytes) {
        Ok(out) => return Ok(out),
        Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
        Err(_) => {}
    }

    // Fallback 1: CRC32-wrapped stream (matching FPDI's gzip header prepending fallback)
    let mut gz_wrapped = Vec::with_capacity(8 + data.len());
    gz_wrapped.extend_from_slice(b"\x1f\x8b\x08\x00\x00\x00\x00\x00");
    gz_wrapped.extend_from_slice(data);
    match read_bounded(GzDecoder::new(gz_wrapped.as_slice()), max_bytes) {
        Ok(out) if !out.is_empty() => return Ok(out),
        Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
        _ => {}
    }

    // Fallback 2: strip 2-byte zlib header and inflate raw deflate stream (matching FPDI)
    if data.len() > 2 {
        match read_bounded(DeflateDecoder::new(&data[2..]), max_bytes) {
            Ok(out) => return Ok(out),
            Err(PdfError::LimitExceeded(msg)) => return Err(PdfError::LimitExceeded(msg)),
            Err(_) => {}
        }
    }

    Err(PdfError::Filter(
        "error while decompressing FlateDecode stream".to_owned(),
    ))
}

fn read_bounded<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>> {
    let limit = max_bytes.saturating_add(1) as u64;
    let mut limited = reader.take(limit);
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];

    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| PdfError::Filter(format!("deflate stream error: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "decompressed stream exceeds maximum size of {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Decodes an `LZWDecode` (`/LZWDecode` or `/LZW`) stream (`Lzw::decode` in PHP).
///
/// Enforces `max_bytes` on every emitted sequence to guard against LZW expansion bombs.
pub fn decode_lzw(data: &[u8], early_change: bool, max_bytes: usize) -> Result<Vec<u8>> {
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

    while let Some(code) = next_lzw_code(data, &mut byte_ptr, &mut next_data, &mut next_bits, bits_to_get) {
        if code == 257 {
            break;
        }
        if code == 256 {
            table = init_lzw_table();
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
            return Err(PdfError::LimitExceeded(format!(
                "LZW decoded stream exceeds maximum size of {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&entry);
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
    while *next_bits < bits_to_get {
        if *byte_ptr >= data.len() {
            return None;
        }
        *next_data = (*next_data << 8) | u32::from(data[*byte_ptr]);
        *byte_ptr += 1;
        *next_bits += 8;
    }
    let mask = (1u32 << bits_to_get) - 1;
    let code = (*next_data >> (*next_bits - bits_to_get)) & mask;
    *next_bits -= bits_to_get;
    Some(code as usize)
}

/// Decodes an `ASCII85Decode` (`/ASCII85Decode` or `/A85`) stream (`Ascii85::decode` in PHP).
pub fn decode_ascii85(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let filtered: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();

    let mut out = Vec::new();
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

    Ok(out)
}

/// Decodes an `ASCIIHexDecode` (`/ASCIIHexDecode` or `/AHx`) stream (`AsciiHex::decode` in PHP).
pub fn decode_ascii_hex(data: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    // Stop at trailing '>' (matching PHP's rtrim + hex extraction)
    let end = data.iter().position(|&b| b == b'>').unwrap_or(data.len());
    let mut out = Vec::new();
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

    Ok(out)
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

/// Decodes TIFF (predictor 2) or PNG (predictors 10-15) stream predictors.
pub fn decode_predictor(
    data: &[u8],
    predictor: i64,
    colors: usize,
    bits_per_component: usize,
    columns: usize,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if predictor <= 1 {
        return Ok(data.to_vec());
    }
    if colors == 0 || bits_per_component == 0 || columns == 0 {
        return Err(PdfError::Filter(
            "invalid predictor parameters (colors, bits_per_component, and columns must be > 0)".to_owned(),
        ));
    }

    let bytes_per_pixel = colors
        .checked_mul(bits_per_component)
        .and_then(|v| v.checked_add(7))
        .map(|v| v / 8)
        .filter(|&v| v > 0)
        .ok_or_else(|| PdfError::Filter("predictor bytes_per_pixel overflow".to_owned()))?;

    let row_bytes = columns
        .checked_mul(colors)
        .and_then(|v| v.checked_mul(bits_per_component))
        .and_then(|v| v.checked_add(7))
        .map(|v| v / 8)
        .filter(|&v| v > 0)
        .ok_or_else(|| PdfError::Filter("predictor row_bytes overflow".to_owned()))?;

    if predictor == 2 {
        // TIFF Predictor 2 (horizontal differencing for 8-bit samples)
        if bits_per_component != 8 {
            return Err(PdfError::Filter(format!(
                "TIFF predictor with {bits_per_component} bits per component is not supported"
            )));
        }
        if data.len() > max_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "predictor output exceeds maximum size of {max_bytes} bytes"
            )));
        }
        let mut out = data.to_vec();
        for row in out.chunks_mut(row_bytes) {
            for i in bytes_per_pixel..row.len() {
                row[i] = row[i].wrapping_add(row[i - bytes_per_pixel]);
            }
        }
        return Ok(out);
    }

    if (10..=15).contains(&predictor) {
        let stride = row_bytes
            .checked_add(1)
            .ok_or_else(|| PdfError::Filter("PNG predictor stride overflow".to_owned()))?;
        let row_count = data.len() / stride;
        let expected_out = row_count
            .checked_mul(row_bytes)
            .ok_or_else(|| PdfError::Filter("PNG predictor output size overflow".to_owned()))?;
        if expected_out > max_bytes {
            return Err(PdfError::LimitExceeded(format!(
                "PNG predictor output exceeds maximum size of {max_bytes} bytes"
            )));
        }

        let mut out = Vec::with_capacity(expected_out);
        let mut prev_row = vec![0u8; row_bytes];
        let mut curr_row = vec![0u8; row_bytes];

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

        return Ok(out);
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

/// Applies every filter declared in `dict` (`/Filter` and `/DecodeParms`) to `raw_data`.
pub fn decode_stream_filters(
    raw_data: &[u8],
    dict: &PdfDictionary,
    limits: &ParserLimits,
) -> Result<Vec<u8>> {
    let filters: Vec<String> = match dict.get("Filter") {
        None | Some(PdfValue::Null) => return Ok(raw_data.to_vec()),
        Some(PdfValue::Name(name)) => vec![name.clone()],
        Some(PdfValue::Array(arr)) => arr
            .iter()
            .filter_map(|v| match v {
                PdfValue::Name(n) => Some(n.clone()),
                _ => None,
            })
            .collect(),
        _ => return Ok(raw_data.to_vec()),
    };

    if filters.is_empty() {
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

    let mut current = raw_data.to_vec();
    for (idx, filter) in filters.iter().enumerate() {
        let parm = decode_parms.get(idx).copied().flatten();
        match filter.as_str() {
            "FlateDecode" | "Fl" => {
                current = decode_flate(&current, limits.max_decompressed_stream_bytes)?;
                if let Some(p) = parm {
                    current = apply_decode_parms(&current, p, limits.max_decompressed_stream_bytes)?;
                }
            }
            "LZWDecode" | "LZW" => {
                let early_change = parm
                    .and_then(|p| p.get("EarlyChange"))
                    .and_then(|v| v.as_i64().ok())
                    != Some(0);
                current = decode_lzw(&current, early_change, limits.max_decompressed_stream_bytes)?;
                if let Some(p) = parm {
                    current = apply_decode_parms(&current, p, limits.max_decompressed_stream_bytes)?;
                }
            }
            "ASCII85Decode" | "A85" => {
                current = decode_ascii85(&current, limits.max_decompressed_stream_bytes)?;
            }
            "ASCIIHexDecode" | "AHx" => {
                current = decode_ascii_hex(&current, limits.max_decompressed_stream_bytes)?;
            }
            "Crypt" => {
                if let Some(p) = parm
                    && let Some(PdfValue::Name(name)) = p.get("Name")
                    && name != "Identity"
                {
                    return Err(PdfError::UnsupportedFilter(format!(
                        "Crypt filter with /Name /{name}"
                    )));
                }
            }
            other => {
                return Err(PdfError::UnsupportedFilter(other.to_owned()));
            }
        }
    }

    Ok(current)
}

fn apply_decode_parms(data: &[u8], parm: &PdfDictionary, max_bytes: usize) -> Result<Vec<u8>> {
    let predictor = parm.get("Predictor").and_then(|v| v.as_i64().ok()).unwrap_or(1);
    if predictor <= 1 {
        return Ok(data.to_vec());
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

    decode_predictor(
        data,
        predictor,
        colors as usize,
        bpc as usize,
        columns as usize,
        max_bytes,
    )
}
