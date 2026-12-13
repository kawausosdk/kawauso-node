//! Zero-gas-float ERC-4337 / EIP-7702 paymaster-funded `UserOperation` validation.

use serde_json::Value;

use crate::RelayNodeError;

const ZERO_ADDR_HEX: &str = "0000000000000000000000000000000000000000";

/// Enforce that `user_op_json` is strictly paymaster-sponsored (ERC-4337 v0.6/v0.7 or EIP-7702)
/// so uniform community nodes NEVER need ETH gas float or hot signing keys.
///
/// # Errors
/// Returns [`RelayNodeError::ZeroGasFloatViolation`] if paymaster sponsorship is absent or invalid.
pub fn validate_paymaster_funded_user_op(user_op_json: &Value) -> Result<(), RelayNodeError> {
    let obj = user_op_json
        .as_object()
        .ok_or(RelayNodeError::ZeroGasFloatViolation(
            "user_op_json must be a JSON object",
        ))?;

    for forbidden in ["privateKey", "private_key", "mnemonic", "seedPhrase"] {
        if obj.contains_key(forbidden) {
            return Err(RelayNodeError::ZeroGasFloatViolation(
                "hot key material forbidden in UserOperation",
            ));
        }
    }

    let sender_ok = obj
        .get("sender")
        .and_then(Value::as_str)
        .is_some_and(is_nonzero_evm_addr);
    if !sender_ok {
        return Err(RelayNodeError::ZeroGasFloatViolation(
            "valid non-zero sender address required",
        ));
    }

    // ERC-4337 v0.6: paymasterAndData = 20-byte non-zero paymaster address + sponsorship bytes
    let has_v06_paymaster = obj
        .get("paymasterAndData")
        .and_then(Value::as_str)
        .is_some_and(|raw| {
            raw.strip_prefix("0x")
                .and_then(|h| h.get(..40))
                .is_some_and(|prefix| is_nonzero_evm_addr(&format!("0x{prefix}")))
        });

    // ERC-4337 v0.7: separate `paymaster` address + non-empty `paymasterData`
    let has_v07_paymaster = obj
        .get("paymaster")
        .and_then(Value::as_str)
        .is_some_and(is_nonzero_evm_addr)
        && obj
            .get("paymasterData")
            .and_then(Value::as_str)
            .is_some_and(|d| d.starts_with("0x") && d.len() >= 4);

    // EIP-7702 delegated account sponsorship: non-empty `authorizationList` + non-zero `paymaster`
    let has_eip7702_sponsored = obj
        .get("authorizationList")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
        && obj
            .get("paymaster")
            .and_then(Value::as_str)
            .is_some_and(is_nonzero_evm_addr);

    if has_v06_paymaster || has_v07_paymaster || has_eip7702_sponsored {
        Ok(())
    } else {
        Err(RelayNodeError::ZeroGasFloatViolation(
            "ERC-4337 paymasterAndData/paymaster or EIP-7702 sponsorship required",
        ))
    }
}

fn is_nonzero_evm_addr(raw: &str) -> bool {
    let Some(h) = raw.trim().strip_prefix("0x") else {
        return false;
    };
    h.len() == 40
        && h.bytes().all(|b| b.is_ascii_hexdigit())
        && !h.eq_ignore_ascii_case(ZERO_ADDR_HEX)
}
