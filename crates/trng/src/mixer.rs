//! Domain-separated `BLAKE3` entropy mixer with zeroize-on-drop state.

use core::fmt;

use blake3::Hasher;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::drand::{DrandBeacon, DrandVerifier};
use crate::entropy::{HardwareSource, SystemEntropy, collect_system_entropy};
use crate::error::TrngError;

const MIXER_CONTEXT: &str = "kawauso.trng.v1.blake3-mixer";
const STREAM_CONTEXT: &str = "kawauso.trng.v1.xof-stream";

/// Mixed hybrid entropy stream backed by a 32-byte zeroized `BLAKE3` key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MixedRng {
    key: [u8; 32],
    counter: u64,
    #[zeroize(skip)]
    hw_source: HardwareSource,
    #[zeroize(skip)]
    used_drand: bool,
}

impl fmt::Debug for MixedRng {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MixedRng")
            .field("key", &"<redacted>")
            .field("counter", &self.counter)
            .field("hw_source", &self.hw_source)
            .field("used_drand", &self.used_drand)
            .finish()
    }
}

impl MixedRng {
    /// Collect OS `getrandom`, optional `x86_64` `RDSEED`, and optional validated `drand` beacon,
    /// mixing all inputs with domain-separated `BLAKE3`.
    ///
    /// # Errors
    /// Returns `TrngError` if OS entropy fails or a provided `drand` beacon fails validation.
    pub fn from_system(
        beacon: Option<&DrandBeacon>,
        min_round: u64,
        verifier: Option<&dyn DrandVerifier>,
        domain: &[u8],
    ) -> Result<Self, TrngError> {
        let sys = collect_system_entropy()?;
        Self::from_parts(&sys, beacon, min_round, verifier, domain)
    }

    /// Mix explicit `SystemEntropy` and optional `DrandBeacon` with domain separation.
    ///
    /// # Errors
    /// Returns `TrngError` if the provided `drand` beacon fails validation.
    pub fn from_parts(
        sys: &SystemEntropy,
        beacon: Option<&DrandBeacon>,
        min_round: u64,
        verifier: Option<&dyn DrandVerifier>,
        domain: &[u8],
    ) -> Result<Self, TrngError> {
        let mut hasher = Hasher::new_derive_key(MIXER_CONTEXT);
        hash_tagged(&mut hasher, b"domain", domain);
        hash_tagged(&mut hasher, b"os", &*sys.os_bytes);
        match &sys.hw_bytes {
            Some(hw) => hash_tagged(&mut hasher, b"rdseed", &**hw),
            None => hash_tagged(&mut hasher, b"rdseed", b"absent"),
        }
        let used_drand = if let Some(b) = beacon {
            b.validate(min_round, verifier)?;
            hash_tagged(&mut hasher, b"drand.chain", &b.chain_hash);
            hash_tagged(&mut hasher, b"drand.round", &b.round.to_be_bytes());
            hash_tagged(&mut hasher, b"drand.sig", &b.signature);
            hash_tagged(&mut hasher, b"drand.rand", &b.randomness);
            true
        } else {
            hash_tagged(&mut hasher, b"drand", b"absent");
            false
        };
        Ok(Self {
            key: hasher.finalize().into(),
            counter: 0,
            hw_source: sys.hw_source,
            used_drand,
        })
    }

    /// Construct a deterministic mixer from a caller-provided seed (for unit testing).
    pub fn from_seed(seed: [u8; 32], domain: &[u8]) -> Self {
        let mut hasher = Hasher::new_derive_key(MIXER_CONTEXT);
        hash_tagged(&mut hasher, b"seed", &seed);
        hash_tagged(&mut hasher, b"domain", domain);
        Self {
            key: hasher.finalize().into(),
            counter: 0,
            hw_source: HardwareSource::OsFallback,
            used_drand: false,
        }
    }

    /// Whether hardware `RDSEED` contributed to this mixer.
    pub const fn hardware_source(&self) -> HardwareSource {
        self.hw_source
    }

    /// Whether a validated `drand` quicknet beacon contributed to this mixer.
    pub const fn used_drand(&self) -> bool {
        self.used_drand
    }

    /// Emit the next 64-bit pseudorandom word using `BLAKE3` keyed hashing + monotonic counter.
    pub fn next_u64(&mut self) -> u64 {
        let block = self.next_block();
        let mut word = [0_u8; 8];
        word.copy_from_slice(&block[..8]);
        u64::from_le_bytes(word)
    }

    /// Fill `dest` with pseudorandom bytes derived from the mixed keystream.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(32) {
            let block = self.next_block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }

    fn next_block(&mut self) -> Zeroizing<[u8; 32]> {
        let mut hasher = Hasher::new_keyed(&self.key);
        hasher.update(STREAM_CONTEXT.as_bytes());
        hasher.update(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        Zeroizing::new(hasher.finalize().into())
    }
}

fn hash_tagged(hasher: &mut Hasher, tag: &[u8], data: &[u8]) {
    let tag_len = u64::try_from(tag.len()).unwrap_or(u64::MAX);
    let data_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    hasher.update(&tag_len.to_le_bytes());
    hasher.update(tag);
    hasher.update(&data_len.to_le_bytes());
    hasher.update(data);
}
