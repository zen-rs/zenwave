//! W3C WebTransport `serverCertificateHashes` leaf certificate verification
//! (W3C WebTransport §5.2).
//!
//! Enforces:
//! 1. Leaf certificate DER SHA-256 matches one of the caller-supplied hashes.
//! 2. Leaf certificate validity window is at most 14 days (`1_209_600` seconds)
//!    and contains the current wall-clock time.
//! 3. TLS 1.3 handshake signature is verified using the active `CryptoProvider`
//!    (never bypassed).

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustls::{
    CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest as _, Sha256};

/// Maximum certificate validity period permitted by W3C WebTransport §5.2
/// (`14` days = `1_209_600` seconds).
const MAX_VALIDITY_SECS: u64 = 14 * 24 * 60 * 60;

/// Checks a DER-encoded leaf certificate against `expected_hashes` and the W3C
/// 14-day validity rule at `now`.
pub fn verify_leaf_hash(
    leaf_der: &[u8],
    expected_hashes: &[[u8; 32]],
    now: SystemTime,
) -> Result<(), CertificateError> {
    let digest: [u8; 32] = Sha256::digest(leaf_der).into();
    if !expected_hashes.contains(&digest) {
        return Err(CertificateError::UnknownIssuer);
    }
    let (not_before, not_after) =
        parse_x509_validity(leaf_der).ok_or(CertificateError::BadEncoding)?;
    let now_secs = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    if now_secs < not_before {
        return Err(CertificateError::NotValidYet);
    }
    if now_secs > not_after {
        return Err(CertificateError::Expired);
    }
    if not_after.saturating_sub(not_before) > MAX_VALIDITY_SECS {
        return Err(CertificateError::Other(rustls::OtherError(Arc::new(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "WebTransport serverCertificateHashes leaf validity exceeds 14 days",
            ),
        ))));
    }
    Ok(())
}

/// `rustls` [`ServerCertVerifier`] implementing W3C `serverCertificateHashes`.
#[derive(Debug)]
pub struct CertHashVerifier {
    hashes: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl CertHashVerifier {
    pub(crate) const fn new(hashes: Vec<[u8; 32]>, provider: Arc<CryptoProvider>) -> Self {
        Self { hashes, provider }
    }
}

impl ServerCertVerifier for CertHashVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let now_sys = UNIX_EPOCH + Duration::from_secs(now.as_secs());
        verify_leaf_hash(end_entity.as_ref(), &self.hashes, now_sys)
            .map_err(TlsError::InvalidCertificate)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Minimal DER parser extracting `(notBefore, notAfter)` UNIX timestamps from an
/// X.509 `Certificate` (`SEQUENCE { tbsCertificate SEQUENCE { ... Validity } }`).
fn parse_x509_validity(der: &[u8]) -> Option<(u64, u64)> {
    let (cert_body, rest) = read_tlv(der, 0x30)?;
    if !rest.is_empty() {
        return None;
    }
    let (mut tbs, _) = read_tlv(cert_body, 0x30)?;
    // Optional [0] EXPLICIT version (tag 0xa0).
    if tbs.first().copied() == Some(0xa0) {
        let (_, after) = read_tlv(tbs, 0xa0)?;
        tbs = after;
    }
    // serialNumber (INTEGER 0x02)
    let (_, tbs) = read_tlv(tbs, 0x02)?;
    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (_, tbs) = read_tlv(tbs, 0x30)?;
    // issuer (Name SEQUENCE 0x30)
    let (_, tbs) = read_tlv(tbs, 0x30)?;
    // validity (Validity SEQUENCE 0x30)
    let (validity, _) = read_tlv(tbs, 0x30)?;
    let (not_before, rest) = read_x509_time(validity)?;
    let (not_after, rest) = read_x509_time(rest)?;
    if !rest.is_empty() {
        return None;
    }
    Some((not_before, not_after))
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if *input.first()? != expected_tag {
        return None;
    }
    let (len, hdr) = read_der_len(&input[1..])?;
    let start = 1 + hdr;
    let end = start.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[start..end], &input[end..]))
}

fn read_der_len(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first & 0x80 == 0 {
        return Some((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 || input.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for &b in &input[1..=count] {
        len = (len << 8) | usize::from(b);
    }
    Some((len, 1 + count))
}

fn read_x509_time(input: &[u8]) -> Option<(u64, &[u8])> {
    let tag = *input.first()?;
    let (bytes, rest) = read_tlv(input, tag)?;
    let s = core::str::from_utf8(bytes).ok()?;
    let (year, tail) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1: 50..99 => 19xx, 00..49 => 20xx)
        0x17 if s.len() == 13 && s.ends_with('Z') => {
            let yy: i64 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..12])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if s.len() == 15 && s.ends_with('Z') => {
            let year: i64 = s[0..4].parse().ok()?;
            (year, &s[4..14])
        }
        _ => return None,
    };
    let month: u32 = tail[0..2].parse().ok()?;
    let day: u32 = tail[2..4].parse().ok()?;
    let hour: u64 = tail[4..6].parse().ok()?;
    let minute: u64 = tail[6..8].parse().ok()?;
    let second: u64 = tail[8..10].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    #[allow(clippy::cast_sign_loss)]
    let ts = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?;
    Some((ts, rest))
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_matches_known_epochs() {
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(2026, 12, 6), Some(20_793));
    }
}
