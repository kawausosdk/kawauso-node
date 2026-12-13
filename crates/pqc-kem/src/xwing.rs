//! X-Wing (X25519 + ML-KEM-768) post-quantum KEM wrappers using `x-wing`.

use x_wing::{
    CIPHERTEXT_SIZE, Ciphertext, DECAPSULATION_KEY_SIZE, Decapsulate, DecapsulationKey,
    Decapsulator, ENCAPSULATION_KEY_SIZE, Encapsulate, EncapsulationKey, Kem, KeyExport,
    TryKeyInit, XWingKem,
};
use zeroize::Zeroizing;

use crate::error::PqcKemError;

/// Size in bytes of an X-Wing encapsulation (public) key (`1216`).
pub const XWING_EK_LEN: usize = ENCAPSULATION_KEY_SIZE;
/// Size in bytes of an X-Wing decapsulation (private) key seed (`32`).
pub const XWING_DK_LEN: usize = DECAPSULATION_KEY_SIZE;
/// Size in bytes of an X-Wing ciphertext (`1120`).
pub const XWING_CT_LEN: usize = CIPHERTEXT_SIZE;
/// Size in bytes of the derived X-Wing shared secret (`32`).
pub const XWING_SHARED_LEN: usize = 32;

/// Generate a fresh X-Wing `(DecapsulationKey, EncapsulationKey)` pair from OS entropy.
pub fn generate_key_pair() -> (DecapsulationKey, EncapsulationKey) {
    XWingKem::generate_keypair()
}

/// Serialize an X-Wing encapsulation key to `1216` bytes.
pub fn encapsulation_key_to_bytes(ek: &EncapsulationKey) -> [u8; XWING_EK_LEN] {
    ek.to_bytes().into()
}

/// Derive the X-Wing encapsulation (public) key from a decapsulation key.
pub fn encapsulation_key_from_dk(dk: &DecapsulationKey) -> &EncapsulationKey {
    dk.encapsulation_key()
}

/// Deserialize an X-Wing encapsulation key from `1216` bytes.
///
/// # Errors
/// Returns `PqcKemError::InvalidEncapsulationKey` if length or ML-KEM key encoding is invalid.
pub fn encapsulation_key_from_bytes(bytes: &[u8]) -> Result<EncapsulationKey, PqcKemError> {
    EncapsulationKey::new_from_slice(bytes).map_err(|_| PqcKemError::InvalidEncapsulationKey)
}

/// Deserialize an X-Wing decapsulation key seed from `32` bytes.
///
/// # Errors
/// Returns `PqcKemError::InvalidDecapsulationKeyLength` if `bytes.len() != 32`.
pub fn decapsulation_key_from_bytes(bytes: &[u8]) -> Result<DecapsulationKey, PqcKemError> {
    let arr: &[u8; XWING_DK_LEN] =
        bytes
            .try_into()
            .map_err(|_| PqcKemError::InvalidDecapsulationKeyLength {
                expected: XWING_DK_LEN,
                actual: bytes.len(),
            })?;
    Ok(DecapsulationKey::from(*arr))
}

/// Encapsulate a fresh 32-byte shared secret to `ek`.
pub fn encapsulate(
    ek: &EncapsulationKey,
) -> ([u8; XWING_CT_LEN], Zeroizing<[u8; XWING_SHARED_LEN]>) {
    let (ct, mut ss) = ek.encapsulate();
    let ss_out = Zeroizing::new(ss.into());
    zeroize::Zeroize::zeroize(&mut ss);
    (ct.into(), ss_out)
}

/// Decapsulate an X-Wing ciphertext using `dk`, returning a zeroizing 32-byte shared secret.
///
/// # Errors
/// Returns `PqcKemError::InvalidCiphertextLength` if `ct_bytes.len() != 1120`.
pub fn decapsulate(
    dk: &DecapsulationKey,
    ct_bytes: &[u8],
) -> Result<Zeroizing<[u8; XWING_SHARED_LEN]>, PqcKemError> {
    let ct_arr: &[u8; XWING_CT_LEN] =
        ct_bytes
            .try_into()
            .map_err(|_| PqcKemError::InvalidCiphertextLength {
                expected: XWING_CT_LEN,
                actual: ct_bytes.len(),
            })?;
    let ct = Ciphertext::from(*ct_arr);
    let mut ss = dk.decapsulate(&ct);
    let ss_out = Zeroizing::new(ss.into());
    zeroize::Zeroize::zeroize(&mut ss);
    Ok(ss_out)
}
