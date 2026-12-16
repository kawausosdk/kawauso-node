//! Per-checkout ephemeral stealth and subaddress derivation (`XMR`, `ERC-5564`, `ZEC`, `BTC BIP-352`).
//!
//! Strictly zero-custody: spend private keys are never accepted or stored, secret view keys
//! and ephemeral scalars are wrapped in `Zeroizing`, and error variants never leak key material.

mod bech32;
pub mod btc_silent;
pub mod erc5564;
mod erc5564_util;
mod xmr_base58;
pub mod xmr_subaddr;
pub mod zec_ua;

use thiserror::Error;

pub use btc_silent::{
    Bip352StealthResult, derive_silent_payment_output, derive_silent_payment_with_ephemeral,
    parse_silent_payment_address, recover_silent_payment_privkey,
};
pub use erc5564::{
    Erc5564StealthResult, derive_erc5564_stealth, derive_erc5564_with_ephemeral,
    eip55_checksum_address, eth_address_from_privkey, recover_stealth_privkey,
};
pub use xmr_subaddr::{
    MoneroSubaddressResult, derive_monero_subaddress, verify_monero_subaddress_checksum,
};
pub use zec_ua::{
    ZcashAddressKind, ZcashSelectionResult, select_zcash_diversified_receiver,
    validate_zcash_shielded_address,
};

/// Errors returned by stealth and subaddress derivation routines.
///
/// Messages are intentionally generic so secret keys or derived addresses never appear in logs.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StealthError {
    /// Hex-encoded key or nonce had wrong length or non-hex characters.
    #[error("invalid hex input")]
    InvalidHex,
    /// Provided elliptic curve public key could not be decompressed or was low-order/identity.
    #[error("invalid public key point")]
    InvalidPublicKey,
    /// Provided scalar was zero or outside the valid curve group order.
    #[error("invalid scalar value")]
    InvalidScalar,
    /// Subaddress index `(0, 0)` (primary address) is forbidden for ephemeral checkout derivation.
    #[error("invalid subaddress index: primary address (0, 0) is not allowed")]
    InvalidIndex,
    /// Derived point hit the group identity (negligible probability, rejected fail-closed).
    #[error("derived curve point was identity")]
    IdentityPoint,
    /// Base58 encoding or checksum validation failed.
    #[error("invalid Monero Base58 address or checksum")]
    InvalidMoneroAddress,
    /// ERC-5564 stealth meta-address did not match `st:eth:0x<132-hex>`.
    #[error("invalid ERC-5564 stealth meta-address format")]
    InvalidMetaAddress,
    /// View tag did not match during stealth private key recovery.
    #[error("ERC-5564 view tag mismatch")]
    ViewTagMismatch,
    /// Transparent Zcash (`t1`/`t3`) addresses are forbidden for stealth/Deep Pool settlement.
    #[error("transparent Zcash addresses are rejected; provide a shielded u1/zs1 address")]
    TransparentZcashRejected,
    /// Zcash shielded address failed Bech32/Bech32m format or checksum validation.
    #[error("invalid Zcash shielded address")]
    InvalidZcashAddress,
    /// Zcash diversified receiver pool must contain 2..=128 unique shielded addresses (index 0 reserved).
    #[error("Zcash diversified receiver pool must contain 2..=128 unique valid shielded addresses")]
    InvalidReceiverPool,
    /// Checkout nonce must be 16..=64 hex-encoded bytes.
    #[error("checkout nonce must be 16..=64 bytes of valid hex")]
    InvalidCheckoutNonce,
    /// OS/hardware CSPRNG failed to produce a valid ephemeral scalar.
    #[error("CSPRNG entropy generation failed")]
    EntropyFailure,
    /// Bitcoin BIP-352 Silent Payment address failed Bech32m, HRP, version, or secp256k1 validation.
    #[error("invalid BIP-352 Silent Payment address")]
    InvalidSilentPaymentAddress,
}
