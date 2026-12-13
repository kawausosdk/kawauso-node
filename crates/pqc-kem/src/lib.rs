//! Post-quantum X-Wing KEM, AES-256-GCM AEAD, and blind `#fragment` payload envelopes.

pub mod aes;
pub mod error;
pub mod fragment;
pub mod sphinx;
mod sphinx_crypto;
pub mod sphinx_unwrap;
pub mod surb;
pub mod xwing;

pub use aes::{AES_KEY_LEN, AES_NONCE_LEN, AES_TAG_LEN, decrypt_with_aad, encrypt_with_aad};
pub use error::PqcKemError;
pub use fragment::{
    CHECKOUT_SIGNING_DOMAIN, ORDER_REF_AAD, ORDER_REF_PAD_BUCKET, canonical_fragment_bytes,
    decode_fragment_payload, encode_fragment_payload, open_order_ref, seal_order_ref,
};
pub use sphinx::{
    SPHINX_BODY_BYTES, SPHINX_HEADER_BYTES, SPHINX_MAX_HOPS, SPHINX_PACKET_BYTES,
    SPHINX_SLOT_BYTES, SphinxHop, SphinxPacket, SphinxUnwrap, build_sphinx_packet,
};
pub use sphinx_unwrap::{unwrap_sphinx_layer, unwrap_sphinx_layer_with_tag};
pub use surb::{
    SURB_MAX_PLAINTEXT_BYTES, SURB_REPLY_BYTES, SurbEnvelope, SurbReply, open_surb_reply,
    seal_surb_reply,
};
pub use x_wing::{DecapsulationKey, EncapsulationKey};
pub use xwing::{
    XWING_CT_LEN, XWING_DK_LEN, XWING_EK_LEN, XWING_SHARED_LEN, decapsulate,
    decapsulation_key_from_bytes, encapsulate, encapsulation_key_from_bytes,
    encapsulation_key_from_dk, encapsulation_key_to_bytes, generate_key_pair,
};

#[cfg(test)]
mod tests {
    use types::{CheckoutFragmentPayload, ProcessingMode, SettlementRail};

    use super::{
        PqcKemError, canonical_fragment_bytes, decapsulate, decapsulation_key_from_bytes,
        decode_fragment_payload, decrypt_with_aad, encapsulate, encapsulation_key_from_bytes,
        encapsulation_key_to_bytes, encode_fragment_payload, encrypt_with_aad, generate_key_pair,
        open_order_ref, seal_order_ref,
    };

    #[test]
    fn xwing_and_aes_roundtrip_and_tamper_fail() -> Result<(), PqcKemError> {
        let (dk, ek) = generate_key_pair();
        let ek_rt = encapsulation_key_from_bytes(&encapsulation_key_to_bytes(&ek))?;
        let dk_rt = decapsulation_key_from_bytes(dk.as_bytes())?;

        let (ct, ss_sender) = encapsulate(&ek_rt);
        let ss_recv = decapsulate(&dk_rt, &ct)?;
        assert_eq!(*ss_sender, *ss_recv);

        let sealed = encrypt_with_aad(&ss_sender, b"secret-order-id-42", b"aad-v1")?;
        let opened = decrypt_with_aad(&ss_recv, &sealed, b"aad-v1")?;
        assert_eq!(&*opened, b"secret-order-id-42");
        assert_eq!(
            decrypt_with_aad(&ss_recv, &sealed, b"wrong-aad"),
            Err(PqcKemError::AeadFailed)
        );
        Ok(())
    }

    #[test]
    fn fragment_canonical_bytes_envelope_and_url_roundtrip() -> Result<(), PqcKemError> {
        let (dk, ek) = generate_key_pair();
        let encrypted_order_ref = seal_order_ref(&ek, br#"{"order":"ord_991","sku":"tea"}"#)?;
        let short_sealed = seal_order_ref(&ek, b"a")?;
        let long_sealed = seal_order_ref(&ek, &[b'z'; 200])?;
        assert_eq!(short_sealed.len(), long_sealed.len());
        assert_eq!(encrypted_order_ref.len(), short_sealed.len());
        assert_eq!(&*open_order_ref(&dk, &short_sealed)?, b"a");
        assert_eq!(&*open_order_ref(&dk, &long_sealed)?, &[b'z'; 200]);
        let opened = open_order_ref(&dk, &encrypted_order_ref)?;
        assert_eq!(&*opened, br#"{"order":"ord_991","sku":"tea"}"#);

        let (wrong_dk, _) = generate_key_pair();
        assert_eq!(
            open_order_ref(&wrong_dk, &encrypted_order_ref),
            Err(PqcKemError::AeadFailed)
        );

        let payload = CheckoutFragmentPayload {
            destination: "84Abc...".into(),
            amount: "12.500000".into(),
            settlement_rail: SettlementRail::NativeXmr,
            asset: "XMR".into(),
            encrypted_order_ref,
            merchant_pubkey_hybrid: "pk_hex".into(),
            merchant_sig_hybrid: "sig_a".into(),
            mode: ProcessingMode::Stream,
            expires_at_unix: 1_800_000_000,
        };
        let mut payload_other_sig = payload.clone();
        payload_other_sig.merchant_sig_hybrid = "sig_b".into();
        assert_eq!(
            canonical_fragment_bytes(&payload)?,
            canonical_fragment_bytes(&payload_other_sig)?
        );

        let encoded = encode_fragment_payload(&payload)?;
        assert!(!encoded.contains('='));
        assert_eq!(decode_fragment_payload(&format!("#{encoded}"))?, payload);
        Ok(())
    }
}
