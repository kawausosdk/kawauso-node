//! BLS12-381 compressed G1/G2 point encoding validation helpers.

use crate::error::TrngError;

/// BLS12-381 base field modulus `p` in big-endian 48-byte form.
const BLS12_381_P: [u8; 48] = [
    0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6, 0x43, 0x4b, 0xac, 0xd7,
    0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf, 0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24,
    0x1e, 0xab, 0xff, 0xfe, 0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab,
];

/// Validate a 48-byte compressed BLS12-381 G1 encoding (non-infinity, coordinate `< p`).
///
/// # Errors
/// Returns `TrngError` if length != 48, header flags are invalid, or coordinate >= `p`.
pub fn validate_compressed_g1(bytes: &[u8]) -> Result<(), TrngError> {
    if bytes.len() != 48 {
        return Err(TrngError::InvalidPointLength {
            label: "G1 signature",
            expected: 48,
            actual: bytes.len(),
        });
    }
    if (bytes[0] & 0x80) == 0 || (bytes[0] & 0x40) != 0 {
        return Err(TrngError::InvalidGroupElement("G1"));
    }
    let mut coord = [0_u8; 48];
    coord.copy_from_slice(bytes);
    coord[0] &= 0x1f;
    if coord >= BLS12_381_P {
        return Err(TrngError::InvalidGroupElement("G1"));
    }
    Ok(())
}

/// Validate a 96-byte compressed BLS12-381 G2 encoding (non-infinity, both Fp limbs `< p`).
///
/// # Errors
/// Returns `TrngError` if length != 96, header flags are invalid, or either limb >= `p`.
pub fn validate_compressed_g2(bytes: &[u8]) -> Result<(), TrngError> {
    if bytes.len() != 96 {
        return Err(TrngError::InvalidPointLength {
            label: "G2 public key",
            expected: 96,
            actual: bytes.len(),
        });
    }
    if (bytes[0] & 0x80) == 0 || (bytes[0] & 0x40) != 0 {
        return Err(TrngError::InvalidGroupElement("G2"));
    }
    let mut c1 = [0_u8; 48];
    c1.copy_from_slice(&bytes[..48]);
    c1[0] &= 0x1f;
    let mut c0 = [0_u8; 48];
    c0.copy_from_slice(&bytes[48..96]);
    if c1 >= BLS12_381_P || c0 >= BLS12_381_P {
        return Err(TrngError::InvalidGroupElement("G2"));
    }
    Ok(())
}
