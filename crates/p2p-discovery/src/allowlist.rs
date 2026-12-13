//! Approved binary SHA-256 and hardware TEE measurement allowlists.

use std::collections::HashSet;

use crate::DiscoveryError;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovedBinaryAllowlist {
    hashes: HashSet<[u8; 32]>,
    tee_measurements: HashSet<[u8; 48]>,
    require_tee: bool,
}

impl ApprovedBinaryAllowlist {
    pub fn new(hashes: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self {
            hashes: hashes.into_iter().collect(),
            tee_measurements: HashSet::new(),
            require_tee: false,
        }
    }

    /// Build an allowlist from 64-character hex SHA-256 digests.
    ///
    /// # Errors
    /// Returns [`DiscoveryError::IntegrityFailed`] on invalid hex or length.
    pub fn from_hex_hashes<'a>(
        hex_hashes: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, DiscoveryError> {
        let mut hashes = HashSet::new();
        for raw in hex_hashes {
            hashes.insert(decode_fixed_hex::<32>(raw, "bad binary hash")?);
        }
        Ok(Self::new(hashes))
    }

    /// Pin approved 48-byte hardware TEE measurements (AMD SEV-SNP / Intel TDX `MRTD`).
    ///
    /// # Errors
    /// Returns [`DiscoveryError::IntegrityFailed`] on invalid hex or length.
    pub fn with_approved_tee_measurements<'a>(
        mut self,
        hex_measurements: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, DiscoveryError> {
        for raw in hex_measurements {
            self.tee_measurements
                .insert(decode_fixed_hex::<48>(raw, "bad TEE measurement")?);
        }
        Ok(self)
    }

    #[must_use]
    pub const fn with_require_tee(mut self, require: bool) -> Self {
        self.require_tee = require;
        self
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.hashes.contains(hash)
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub const fn requires_tee(&self) -> bool {
        self.require_tee
    }

    pub fn has_tee_measurement_allowlist(&self) -> bool {
        !self.tee_measurements.is_empty()
    }

    pub fn contains_tee_measurement(&self, measurement: &[u8; 48]) -> bool {
        self.tee_measurements.contains(measurement)
    }
}

pub(crate) fn decode_fixed_hex<const N: usize>(
    raw: &str,
    msg: &'static str,
) -> Result<[u8; N], DiscoveryError> {
    let s = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    let b = hex::decode(s).map_err(|_| DiscoveryError::IntegrityFailed(msg))?;
    b.try_into()
        .map_err(|_| DiscoveryError::IntegrityFailed(msg))
}
