//! Hybrid OS (`getrandom`) and hardware (`RdSeed`) entropy collection.

use zeroize::Zeroizing;

use crate::error::TrngError;

/// Indicates whether hardware `RdSeed` contributed alongside OS `getrandom`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareSource {
    /// Intel/AMD `RDSEED` instruction verified via CPUID and mixed in.
    RdSeed,
    /// Non-x86 architecture or CPU without `RDSEED`; fell back to OS CSPRNG.
    OsFallback,
}

/// Ephemeral raw entropy sample zeroized automatically on drop.
#[derive(Debug)]
pub struct SystemEntropy {
    pub(crate) os_bytes: Zeroizing<[u8; 32]>,
    pub(crate) hw_bytes: Option<Zeroizing<[u8; 32]>>,
    pub(crate) hw_source: HardwareSource,
}

impl SystemEntropy {
    /// Hardware contribution status of this entropy sample.
    pub const fn hardware_source(&self) -> HardwareSource {
        self.hw_source
    }
}

/// Collect 32 bytes from the operating system CSPRNG (`getrandom`).
///
/// # Errors
/// Returns `TrngError::OsEntropy` if the OS entropy source fails.
pub fn os_entropy_32() -> Result<Zeroizing<[u8; 32]>, TrngError> {
    let mut buf = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *buf).map_err(|err| TrngError::OsEntropy(err.to_string()))?;
    Ok(buf)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "rdseed")]
unsafe fn fill_rdseed_32(out: &mut [u8; 32]) -> bool {
    for chunk in out.chunks_exact_mut(8) {
        let mut word = 0_u64;
        let mut ok = false;
        for _ in 0..64 {
            if core::arch::x86_64::_rdseed64_step(&mut word) == 1 {
                ok = true;
                break;
            }
        }
        if !ok {
            return false;
        }
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    true
}

/// Attempt to collect 32 bytes from `x86_64` `RDSEED` after a safe CPUID feature check.
#[cfg(target_arch = "x86_64")]
pub fn collect_hardware_entropy() -> Option<Zeroizing<[u8; 32]>> {
    if !std::arch::is_x86_feature_detected!("rdseed") {
        return None;
    }
    let mut buf = Zeroizing::new([0_u8; 32]);
    // SAFETY: `is_x86_feature_detected!("rdseed")` confirmed CPUID RDSEED support.
    let ok = unsafe { fill_rdseed_32(&mut buf) };
    ok.then_some(buf)
}

/// Non-x86 fallback: returns `None` so the mixer proceeds with OS CSPRNG + drand.
#[cfg(not(target_arch = "x86_64"))]
pub fn collect_hardware_entropy() -> Option<Zeroizing<[u8; 32]>> {
    None
}

/// Gather OS CSPRNG bytes plus optional hardware `RDSEED` entropy.
///
/// # Errors
/// Returns `TrngError::OsEntropy` if OS `getrandom` fails.
pub fn collect_system_entropy() -> Result<SystemEntropy, TrngError> {
    let os_bytes = os_entropy_32()?;
    let hw_bytes = collect_hardware_entropy();
    let hw_source = if hw_bytes.is_some() {
        HardwareSource::RdSeed
    } else {
        HardwareSource::OsFallback
    };
    Ok(SystemEntropy {
        os_bytes,
        hw_bytes,
        hw_source,
    })
}

#[cfg(test)]
mod tests {
    use super::{HardwareSource, collect_system_entropy, os_entropy_32};
    use crate::error::TrngError;

    #[test]
    fn os_entropy_produces_non_zero_unique_samples() -> Result<(), TrngError> {
        let a = os_entropy_32()?;
        let b = os_entropy_32()?;
        assert_ne!(&*a, &[0_u8; 32]);
        assert_ne!(&*a, &*b);
        Ok(())
    }

    #[test]
    fn system_entropy_collects_with_fallback_or_rdseed() -> Result<(), TrngError> {
        let sample = collect_system_entropy()?;
        assert_ne!(&*sample.os_bytes, &[0_u8; 32]);
        match sample.hardware_source() {
            HardwareSource::RdSeed => assert!(sample.hw_bytes.is_some()),
            HardwareSource::OsFallback => assert!(sample.hw_bytes.is_none()),
        }
        Ok(())
    }

    #[test]
    fn mixer_domain_separation_and_fill_bytes() {
        let mut a = crate::MixedRng::from_seed([1_u8; 32], b"dom-a");
        let mut b = crate::MixedRng::from_seed([1_u8; 32], b"dom-b");
        let (mut buf_a, mut buf_b) = ([0_u8; 40], [0_u8; 40]);
        a.fill_bytes(&mut buf_a);
        b.fill_bytes(&mut buf_b);
        assert_ne!(buf_a, buf_b);
    }
}
