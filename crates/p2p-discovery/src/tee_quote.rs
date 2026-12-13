//! Hardware TEE quote payload decoding and structural binding validation (AMD SEV-SNP / Intel TDX).

use base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{DiscoveryError, TeeKind};

/// Fixed size of an AMD SEV-SNP attestation report (`0x4A0` = 1184 bytes).
pub const SEV_SNP_REPORT_LEN: usize = 1184;
/// Minimum size of an Intel TDX DCAP Quote v4 (`48B` header + `584B` body + `4B` sig len + `>= 64B` sig).
pub const TDX_QUOTE_MIN_LEN: usize = 48 + 584 + 4 + 64;
const TDX_TEE_TYPE: u32 = 0x0000_0081;
const SEV_SNP_POLICY_DEBUG_BIT: u64 = 1 << 19;
const TDX_ATTR_DEBUG_BIT: u64 = 1 << 0;

/// Hardware TEE quote signature verifier (e.g., AMD VCEK / Intel DCAP QVL chain verification).
pub trait TeeSignatureVerifier {
    /// Return `true` only if `quote_bytes` carries a valid hardware certificate chain & signature.
    fn verify_tee_signature(&self, kind: TeeKind, quote_bytes: &[u8]) -> bool;
}

/// Extracted fields from a decoded hardware TEE quote payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTeeQuote {
    pub report_data_prefix: [u8; 32],
    pub measurement: [u8; 48],
}

/// Decode `quote_b64`, enforce non-debug policy flags, and validate layout for `kind`.
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] on `TeeKind::None`, debug flags, or malformed quote.
pub fn parse_and_validate_tee_quote(
    kind: TeeKind,
    quote_b64: &str,
) -> Result<ParsedTeeQuote, DiscoveryError> {
    decode_and_parse_tee_quote(kind, quote_b64).map(|(p, _)| p)
}

/// Decode `quote_b64`, enforce layout & non-debug flags, and verify signature via `verifier`.
///
/// # Errors
/// Returns [`DiscoveryError::IntegrityFailed`] if structural validation or `verifier` fails.
pub fn parse_and_verify_tee_quote(
    kind: TeeKind,
    quote_b64: &str,
    verifier: &dyn TeeSignatureVerifier,
) -> Result<ParsedTeeQuote, DiscoveryError> {
    let (parsed, raw) = decode_and_parse_tee_quote(kind, quote_b64)?;
    if !verifier.verify_tee_signature(kind, &raw) {
        return Err(DiscoveryError::IntegrityFailed("TEE signature invalid"));
    }
    Ok(parsed)
}

fn decode_and_parse_tee_quote(
    kind: TeeKind,
    quote_b64: &str,
) -> Result<(ParsedTeeQuote, Vec<u8>), DiscoveryError> {
    let raw = STANDARD
        .decode(quote_b64.trim())
        .map_err(|_| DiscoveryError::IntegrityFailed("invalid TEE quote base64"))?;
    let parsed = match kind {
        TeeKind::None => return Err(DiscoveryError::IntegrityFailed("TeeKind::None forbidden")),
        TeeKind::AmdSevSnp => parse_sev_snp_report(&raw)?,
        TeeKind::IntelTdx => parse_tdx_quote(&raw)?,
    };
    Ok((parsed, raw))
}

fn read_u64_le(raw: &[u8], off: usize) -> u64 {
    let mut buf = [0_u8; 8];
    buf.copy_from_slice(&raw[off..off + 8]);
    u64::from_le_bytes(buf)
}

fn parse_sev_snp_report(raw: &[u8]) -> Result<ParsedTeeQuote, DiscoveryError> {
    if raw.len() != SEV_SNP_REPORT_LEN {
        return Err(DiscoveryError::IntegrityFailed("invalid SEV-SNP length"));
    }
    if u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) < 2 {
        return Err(DiscoveryError::IntegrityFailed("old SEV-SNP version"));
    }
    if (read_u64_le(raw, 0x08) & SEV_SNP_POLICY_DEBUG_BIT) != 0 {
        return Err(DiscoveryError::IntegrityFailed("SEV-SNP debug forbidden"));
    }
    if raw[0x2A0..0x2E8].iter().all(|&b| b == 0) || raw[0x2E8..0x330].iter().all(|&b| b == 0) {
        return Err(DiscoveryError::IntegrityFailed("SEV-SNP sig missing"));
    }
    let mut report_data_prefix = [0_u8; 32];
    report_data_prefix.copy_from_slice(&raw[0x50..0x70]);
    let mut measurement = [0_u8; 48];
    measurement.copy_from_slice(&raw[0x90..0xC0]);
    Ok(ParsedTeeQuote {
        report_data_prefix,
        measurement,
    })
}

fn parse_tdx_quote(raw: &[u8]) -> Result<ParsedTeeQuote, DiscoveryError> {
    if raw.len() < TDX_QUOTE_MIN_LEN {
        return Err(DiscoveryError::IntegrityFailed("invalid TDX quote length"));
    }
    let version = u16::from_le_bytes([raw[0], raw[1]]);
    let tee_type = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if version != 4 || tee_type != TDX_TEE_TYPE {
        return Err(DiscoveryError::IntegrityFailed("invalid TDX quote header"));
    }
    // TD Quote v4 body starts at offset 48 (0x30); td_attributes is body[120..128] = raw[0xA8..0xB0].
    if (read_u64_le(raw, 0xA8) & TDX_ATTR_DEBUG_BIT) != 0 {
        return Err(DiscoveryError::IntegrityFailed("TDX debug forbidden"));
    }
    let sig_len = usize::try_from(u32::from_le_bytes([
        raw[0x278], raw[0x279], raw[0x27A], raw[0x27B],
    ]))
    .map_err(|_| DiscoveryError::IntegrityFailed("corrupt TDX sig len"))?;
    if sig_len < 64 || raw.len() < 0x27C_usize.saturating_add(sig_len) {
        return Err(DiscoveryError::IntegrityFailed("truncated TDX signature"));
    }
    if raw[0x27C..0x27C + sig_len].iter().all(|&b| b == 0) {
        return Err(DiscoveryError::IntegrityFailed("TDX signature missing"));
    }
    let mut measurement = [0_u8; 48];
    measurement.copy_from_slice(&raw[0xB8..0xE8]);
    let mut report_data_prefix = [0_u8; 32];
    report_data_prefix.copy_from_slice(&raw[0x238..0x258]);
    Ok(ParsedTeeQuote {
        report_data_prefix,
        measurement,
    })
}
