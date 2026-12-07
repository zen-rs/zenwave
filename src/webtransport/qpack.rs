//! Minimal static-table QPACK encoder and decoder (RFC 9204) for the
//! WebTransport Extended `CONNECT` handshake on the `quinn` backend.
//!
//! Because `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0` and
//! `SETTINGS_QPACK_BLOCKED_STREAMS = 0`, every peer response header block uses
//! Required Insert Count = 0, Delta Base = 0, and references only the RFC 9204
//! static table or literal strings (plain or RFC 7541 Huffman-coded).

use bytes::{BufMut as _, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};

use super::WebTransportError;

/// Encodes a list of `(name, value)` header pairs as a QPACK header block with
/// `Required Insert Count = 0` and `Delta Base = 0` (no dynamic table).
pub fn encode_headers(headers: &[(&[u8], &[u8])]) -> BytesMut {
    let mut out = BytesMut::with_capacity(128);
    // Prefix: Required Insert Count = 0, Sign = 0, Delta Base = 0.
    out.put_u8(0x00);
    out.put_u8(0x00);
    for &(name, value) in headers {
        if let Some(index) = static_exact(name, value) {
            // Indexed Field Line, static bit = 1: `11xxxxxx` (6-bit prefix).
            encode_prefixed_int(&mut out, 0xc0, 6, index);
        } else if let Some(index) = static_name(name) {
            // Literal Field Line With Name Reference, static bit = 1: `0101xxxx` (4-bit prefix).
            encode_prefixed_int(&mut out, 0x50, 4, index);
            encode_literal_bytes(&mut out, value);
        } else {
            // Literal Field Line With Literal Name: `0010_0xxx` (3-bit name-len prefix, H=0).
            encode_prefixed_int(&mut out, 0x20, 3, name.len());
            out.extend_from_slice(name);
            encode_literal_bytes(&mut out, value);
        }
    }
    out
}

/// Decodes a QPACK response header block (Required Insert Count = 0) into
/// `(StatusCode, HeaderMap)`.
pub fn decode_response_headers(input: &[u8]) -> Result<(StatusCode, HeaderMap), WebTransportError> {
    let (ric, n1) = decode_prefixed_int(input, 8)?;
    if ric != 0 {
        return Err(WebTransportError::Protocol(
            "peer used QPACK dynamic table despite capacity 0".into(),
        ));
    }
    let (_, n2) = decode_prefixed_int(&input[n1..], 7)?;
    let mut cursor = &input[n1 + n2..];
    let mut status: Option<StatusCode> = None;
    let mut headers = HeaderMap::new();

    while !cursor.is_empty() {
        let first = cursor[0];
        let (name, value) = if first & 0x80 != 0 {
            // Indexed Field Line: must be static (bit 6 == 1).
            if first & 0x40 == 0 {
                return Err(WebTransportError::Protocol(
                    "dynamic QPACK index with capacity 0".into(),
                ));
            }
            let (idx, n) = decode_prefixed_int(cursor, 6)?;
            cursor = &cursor[n..];
            let (n_bytes, v_bytes) = static_entry(idx).ok_or_else(|| {
                WebTransportError::Protocol(format!("invalid QPACK static index {idx}"))
            })?;
            (n_bytes.to_vec(), v_bytes.to_vec())
        } else if first & 0x40 != 0 {
            // Literal Field Line With Name Reference: must be static (bit 4 == 1).
            if first & 0x10 == 0 {
                return Err(WebTransportError::Protocol(
                    "dynamic QPACK name ref with capacity 0".into(),
                ));
            }
            let (idx, n) = decode_prefixed_int(cursor, 4)?;
            cursor = &cursor[n..];
            let (n_bytes, _) = static_entry(idx).ok_or_else(|| {
                WebTransportError::Protocol(format!("invalid QPACK static index {idx}"))
            })?;
            let (val, m) = decode_string(cursor, 7)?;
            cursor = &cursor[m..];
            (n_bytes.to_vec(), val)
        } else if first & 0x20 != 0 {
            // Literal Field Line With Literal Name (H bit at bit 3, 3-bit prefix).
            let (name, n) = decode_string(cursor, 3)?;
            cursor = &cursor[n..];
            let (val, m) = decode_string(cursor, 7)?;
            cursor = &cursor[m..];
            (name, val)
        } else {
            return Err(WebTransportError::Protocol(
                "unsupported QPACK post-base instruction".into(),
            ));
        };

        if name == b":status" {
            let code = StatusCode::from_bytes(&value)
                .map_err(|_| WebTransportError::Protocol("invalid :status".into()))?;
            status = Some(code);
        } else if !name.starts_with(b":")
            && let (Ok(hdr_name), Ok(hdr_val)) = (
                HeaderName::from_bytes(&name),
                HeaderValue::from_bytes(&value),
            )
        {
            headers.append(hdr_name, hdr_val);
        }
    }

    let status = status.ok_or_else(|| WebTransportError::Protocol("missing :status".into()))?;
    Ok((status, headers))
}

/// Decodes a QPACK header block (Required Insert Count = 0) without requiring
/// `:status`, used by unit tests to inspect request headers.
#[cfg(test)]
pub fn decode_headers(input: &[u8]) -> Result<HeaderMap, WebTransportError> {
    let (ric, n1) = decode_prefixed_int(input, 8)?;
    if ric != 0 {
        return Err(WebTransportError::Protocol("dynamic QPACK".into()));
    }
    let (_, n2) = decode_prefixed_int(&input[n1..], 7)?;
    let mut cursor = &input[n1 + n2..];
    let mut headers = HeaderMap::new();
    while !cursor.is_empty() {
        let first = cursor[0];
        let (name, value) = if first & 0x80 != 0 {
            let (idx, n) = decode_prefixed_int(cursor, 6)?;
            cursor = &cursor[n..];
            let (n_bytes, v_bytes) = static_entry(idx)
                .ok_or_else(|| WebTransportError::Protocol("bad static index".into()))?;
            (n_bytes.to_vec(), v_bytes.to_vec())
        } else if first & 0x40 != 0 {
            let (idx, n) = decode_prefixed_int(cursor, 4)?;
            cursor = &cursor[n..];
            let (n_bytes, _) = static_entry(idx)
                .ok_or_else(|| WebTransportError::Protocol("bad static index".into()))?;
            let (val, m) = decode_string(cursor, 7)?;
            cursor = &cursor[m..];
            (n_bytes.to_vec(), val)
        } else if first & 0x20 != 0 {
            let (name, n) = decode_string(cursor, 3)?;
            cursor = &cursor[n..];
            let (val, m) = decode_string(cursor, 7)?;
            cursor = &cursor[m..];
            (name, val)
        } else {
            return Err(WebTransportError::Protocol("unsupported QPACK".into()));
        };
        if !name.starts_with(b":")
            && let (Ok(hdr_name), Ok(hdr_val)) = (
                HeaderName::from_bytes(&name),
                HeaderValue::from_bytes(&value),
            )
        {
            headers.append(hdr_name, hdr_val);
        }
    }
    Ok(headers)
}

fn encode_prefixed_int(out: &mut BytesMut, pattern: u8, prefix_bits: u8, mut value: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        #[allow(clippy::cast_possible_truncation)]
        out.put_u8(pattern | (value as u8));
        return;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.put_u8(pattern | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        #[allow(clippy::cast_possible_truncation)]
        out.put_u8(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)]
    out.put_u8(value as u8);
}

fn encode_literal_bytes(out: &mut BytesMut, value: &[u8]) {
    // H = 0 (raw bytes), 7-bit length prefix.
    encode_prefixed_int(out, 0x00, 7, value.len());
    out.extend_from_slice(value);
}

fn decode_prefixed_int(input: &[u8], prefix_bits: u8) -> Result<(usize, usize), WebTransportError> {
    let &first = input
        .first()
        .ok_or_else(|| WebTransportError::Protocol("truncated QPACK integer".into()))?;
    let mask = u8::try_from((1u16 << prefix_bits) - 1)
        .map_err(|_| WebTransportError::Protocol("invalid QPACK prefix".into()))?;
    let mut value = usize::from(first & mask);
    if value < usize::from(mask) {
        return Ok((value, 1));
    }
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        let &byte = input
            .get(idx)
            .ok_or_else(|| WebTransportError::Protocol("truncated QPACK integer".into()))?;
        idx += 1;
        if shift >= 28 {
            return Err(WebTransportError::Protocol("QPACK integer overflow".into()));
        }
        value = value
            .checked_add(usize::from(byte & 0x7f) << shift)
            .ok_or_else(|| WebTransportError::Protocol("QPACK integer overflow".into()))?;
        if byte & 0x80 == 0 {
            return Ok((value, idx));
        }
        shift += 7;
    }
}

fn decode_string(input: &[u8], prefix_bits: u8) -> Result<(Vec<u8>, usize), WebTransportError> {
    let &first = input
        .first()
        .ok_or_else(|| WebTransportError::Protocol("truncated QPACK string".into()))?;
    let huffman = (first & (1u8 << prefix_bits)) != 0;
    let (len, hdr) = decode_prefixed_int(input, prefix_bits)?;
    let end = hdr
        .checked_add(len)
        .ok_or_else(|| WebTransportError::Protocol("QPACK string length overflow".into()))?;
    let raw = input
        .get(hdr..end)
        .ok_or_else(|| WebTransportError::Protocol("truncated QPACK string payload".into()))?;
    let bytes = if huffman {
        decode_huffman(raw)?
    } else {
        raw.to_vec()
    };
    Ok((bytes, end))
}

fn static_exact(name: &[u8], value: &[u8]) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|&(n, v)| n == name && v == value)
}

fn static_name(name: &[u8]) -> Option<usize> {
    STATIC_TABLE.iter().position(|&(n, _)| n == name)
}

fn static_entry(index: usize) -> Option<(&'static [u8], &'static [u8])> {
    STATIC_TABLE.get(index).copied()
}

/// Complete RFC 9204 Appendix A QPACK static table (99 entries).
const STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

/// RFC 7541 Appendix B Huffman decoder for servers that Huffman-encode literal
/// response headers (such as `wt-protocol`).
fn decode_huffman(input: &[u8]) -> Result<Vec<u8>, WebTransportError> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut bits: u64 = 0;
    let mut nbits: u8 = 0;

    for &byte in input {
        bits = (bits << 8) | u64::from(byte);
        nbits += 8;
        while nbits >= 5 {
            let mut matched = None;
            for (sym, &(code, len)) in HUFFMAN_TABLE.iter().enumerate() {
                if len <= nbits {
                    let shift = nbits - len;
                    let candidate = (bits >> shift) & ((1u64 << len) - 1);
                    if candidate == u64::from(code) {
                        matched = Some((sym, len));
                        break;
                    }
                }
            }
            if let Some((sym, len)) = matched {
                #[allow(clippy::cast_possible_truncation)]
                out.push(sym as u8);
                nbits -= len;
                bits &= (1u64 << nbits).wrapping_sub(1);
            } else {
                break;
            }
        }
    }
    if nbits > 7 || (nbits > 0 && bits != ((1u64 << nbits) - 1)) {
        return Err(WebTransportError::Protocol(
            "invalid HPACK/QPACK Huffman padding".into(),
        ));
    }
    Ok(out)
}

/// RFC 7541 Appendix B canonical Huffman codes `(code, bit_len)` for bytes 0..=255.
#[allow(clippy::unusual_byte_groupings)]
const HUFFMAN_TABLE: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fff_d8, 23),
    (0xffff_fe2, 28),
    (0xffff_fe3, 28),
    (0xffff_fe4, 28),
    (0xffff_fe5, 28),
    (0xffff_fe6, 28),
    (0xffff_fe7, 28),
    (0xffff_fe8, 28),
    (0xffff_ea, 24),
    (0x3fff_fffc, 30),
    (0xffff_fe9, 28),
    (0xffff_fea, 28),
    (0x3fff_fffd, 30),
    (0xffff_feb, 28),
    (0xffff_fec, 28),
    (0xffff_fed, 28),
    (0xffff_fee, 28),
    (0xffff_fef, 28),
    (0xffff_ff0, 28),
    (0xffff_ff1, 28),
    (0xffff_ff2, 28),
    (0x3fff_fffe, 30),
    (0xffff_ff3, 28),
    (0xffff_ff4, 28),
    (0xffff_ff5, 28),
    (0xffff_ff6, 28),
    (0xffff_ff7, 28),
    (0xffff_ff8, 28),
    (0xffff_ff9, 28),
    (0xffff_ffa, 28),
    (0xffff_ffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffff_ffc, 28),
    (0xfffe6, 20),
    (0x3fff_d2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fff_d3, 22),
    (0x3fff_d4, 22),
    (0x3fff_d5, 22),
    (0x7fff_d9, 23),
    (0x3fff_d6, 22),
    (0x7fff_da, 23),
    (0x7fff_db, 23),
    (0x7fff_dc, 23),
    (0x7fff_dd, 23),
    (0x7fff_de, 23),
    (0xffff_eb, 24),
    (0x7fff_df, 23),
    (0xffff_ec, 24),
    (0xffff_ed, 24),
    (0x3fff_d7, 22),
    (0x7fff_e0, 23),
    (0xffff_ee, 24),
    (0x7fff_e1, 23),
    (0x7fff_e2, 23),
    (0x7fff_e3, 23),
    (0x7fff_e4, 23),
    (0x1fff_dc, 21),
    (0x3fff_d8, 22),
    (0x7fff_e5, 23),
    (0x3fff_d9, 22),
    (0x7fff_e6, 23),
    (0x7fff_e7, 23),
    (0xffff_ef, 24),
    (0x3fff_da, 22),
    (0x1fff_dd, 21),
    (0xfffe9, 20),
    (0x3fff_db, 22),
    (0x3fff_dc, 22),
    (0x7fff_e8, 23),
    (0x7fff_e9, 23),
    (0x1fff_de, 21),
    (0x7fff_ea, 23),
    (0x3fff_dd, 22),
    (0x3fff_de, 22),
    (0xffff_f0, 24),
    (0x1fff_df, 21),
    (0x3fff_df, 22),
    (0x7fff_eb, 23),
    (0x7fff_ec, 23),
    (0x1fff_e0, 21),
    (0x1fff_e1, 21),
    (0x3fff_e0, 22),
    (0x1fff_e2, 21),
    (0x7fff_ed, 23),
    (0x3fff_e1, 22),
    (0x7fff_ee, 23),
    (0x7fff_ef, 23),
    (0xfffea, 20),
    (0x3fff_e2, 22),
    (0x3fff_e3, 22),
    (0x3fff_e4, 22),
    (0x7fff_f0, 23),
    (0x3fff_e5, 22),
    (0x3fff_e6, 22),
    (0x7fff_f1, 23),
    (0x3fff_ff00, 26),
    (0x3fff_ff01, 26),
    (0xfffe_b, 20),
    (0x7fff1, 19),
    (0x3fff_e7, 22),
    (0x7fff_f2, 23),
    (0x3fff_e8, 22),
    (0x1fff_ec, 25),
    (0x3fff_ff02, 26),
    (0x3fff_ff03, 26),
    (0x3fff_ff04, 26),
    (0x7fff_ffde, 27),
    (0x7fff_ffdf, 27),
    (0x3fff_ff05, 26),
    (0xffff_f1, 24),
    (0x1fff_ed, 25),
    (0x7fff2, 19),
    (0x1fff_e3, 21),
    (0x3fff_ff06, 26),
    (0x7fff_ffe0, 27),
    (0x7fff_ffe1, 27),
    (0x3fff_ff07, 26),
    (0x7fff_ffe2, 27),
    (0xffff_f2, 24),
    (0x1fff_e4, 21),
    (0x1fff_e5, 21),
    (0x3fff_ff08, 26),
    (0x3fff_ff09, 26),
    (0xffff_ffd, 28),
    (0x7fff_ffe3, 27),
    (0x7fff_ffe4, 27),
    (0x7fff_ffe5, 27),
    (0xfffec, 20),
    (0xffff_f3, 24),
    (0xfffed, 20),
    (0x1fff_e6, 21),
    (0x3fff_e9, 22),
    (0x1fff_e7, 21),
    (0x1fff_e8, 21),
    (0x7fff_f3, 23),
    (0x3fff_ea, 22),
    (0x3fff_eb, 22),
    (0x1fff_ee, 25),
    (0x1fff_ef, 25),
    (0xffff_f4, 24),
    (0xffff_f5, 24),
    (0x3fff_ff0a, 26),
    (0x7fff_f4, 23),
    (0x3fff_ff0b, 26),
    (0x7fff_ffe6, 27),
    (0x3fff_ff0c, 26),
    (0x3fff_ff0d, 26),
    (0x7fff_ffe7, 27),
    (0x7fff_ffe8, 27),
    (0x7fff_ffe9, 27),
    (0x7fff_ffea, 27),
    (0x7fff_ffeb, 27),
    (0xffff_ffe, 28),
    (0x7fff_ffec, 27),
    (0x7fff_ffed, 27),
    (0x7fff_ffee, 27),
    (0x7fff_ffef, 27),
    (0x7fff_fff0, 27),
    (0x3fff_ff0e, 26),
];
