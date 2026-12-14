//! Unit tests for node binary allowlists, sandbox enforcement, and hardware TEE quote validation.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use p2p_discovery::{
    ApprovedBinaryAllowlist, DiscoveryError, KAWAUSO_NETWORK_REALM, NodeIntegrityAttestation,
    PeerDirectory, PeerRoleFlags, SEV_SNP_REPORT_LEN, SignedPeerDescriptor, TeeAttestation,
    TeeKind, TeeSignatureVerifier, expected_tee_report_data, onion_v3_from_ed25519,
    sign_descriptor, verify_attestation, verify_attestation_with_verifier, verify_descriptor,
    verify_report_data_binding,
};
use pqc_auth::HybridKeypair;

struct MockTee(bool);
impl TeeSignatureVerifier for MockTee {
    fn verify_tee_signature(&self, _kind: TeeKind, _quote_bytes: &[u8]) -> bool {
        self.0
    }
}

fn build_sev_snp_quote_b64(report_data: &[u8; 32], measurement: &[u8; 48]) -> String {
    let mut raw = vec![0_u8; SEV_SNP_REPORT_LEN];
    raw[0..4].copy_from_slice(&2_u32.to_le_bytes());
    raw[0x50..0x70].copy_from_slice(report_data);
    raw[0x90..0xC0].copy_from_slice(measurement);
    raw[0x2A0..0x2E8].fill(0x11);
    raw[0x2E8..0x330].fill(0x22);
    STANDARD.encode(raw)
}

fn make_peer(
    seed: u8,
    sub_ch: char,
    integrity: Option<NodeIntegrityAttestation>,
) -> Result<SignedPeerDescriptor, Box<dyn std::error::Error>> {
    let kp = HybridKeypair::from_seeds(&[seed; 32], &[seed.wrapping_add(1); 32]);
    let mut d = SignedPeerDescriptor {
        network_realm: KAWAUSO_NETWORK_REALM.into(),
        onion_address: onion_v3_from_ed25519(&kp.public_key().ed25519),
        roles: PeerRoleFlags::all_uniform(),
        epoch_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        xmr_subaddress: Some(format!("8{}", sub_ch.to_string().repeat(94))),
        minor_index: Some(7),
        erc5564_stealth_meta_key: None,
        pubkey_ed25519: [0; 32],
        pubkey_mldsa65: Vec::new(),
        signature_hybrid: Vec::new(),
        integrity,
    };
    sign_descriptor(&kp, &mut d)?;
    Ok(d)
}

fn att(bin: [u8; 32], ll: bool, tee: Option<TeeAttestation>) -> NodeIntegrityAttestation {
    NodeIntegrityAttestation {
        release_version: "0.1.0".into(),
        binary_sha256: bin,
        landlock_active: ll,
        seccomp_active: true,
        ram_only: true,
        tee,
    }
}

#[test]
fn valid_attestation_and_tee_quote_binding_succeed() -> Result<(), Box<dyn std::error::Error>> {
    let kp = HybridKeypair::from_seeds(&[0x11; 32], &[0x12; 32]);
    let pk = kp.public_key();
    let (approved, measurement) = ([0xab_u8; 32], [0xcd_u8; 48]);
    let rd = expected_tee_report_data(&pk.ed25519, &pk.mldsa65, &approved);
    let tee = TeeAttestation {
        kind: TeeKind::AmdSevSnp,
        measurement_hex: hex::encode(measurement),
        quote_b64: build_sev_snp_quote_b64(&rd, &measurement),
        report_data_hex: hex::encode(rd),
    };
    let peer = make_peer(0x11, 'A', Some(att(approved, true, Some(tee))))?;
    let allow = ApprovedBinaryAllowlist::from_hex_hashes([hex::encode(approved).as_str()])?
        .with_approved_tee_measurements([hex::encode(measurement).as_str()])?
        .with_require_tee(true);
    verify_descriptor(&peer)?;
    assert!(matches!(
        verify_attestation(&peer, &allow),
        Err(DiscoveryError::IntegrityFailed(_))
    ));
    assert!(matches!(
        verify_attestation_with_verifier(&peer, &allow, Some(&MockTee(false))),
        Err(DiscoveryError::IntegrityFailed(_))
    ));
    verify_attestation_with_verifier(&peer, &allow, Some(&MockTee(true)))?;

    let other_allow = ApprovedBinaryAllowlist::new([approved])
        .with_approved_tee_measurements([hex::encode([0xee_u8; 48]).as_str()])?
        .with_require_tee(true);
    assert!(verify_attestation_with_verifier(&peer, &other_allow, Some(&MockTee(true))).is_err());
    let mut tampered = peer;
    if let Some(ref mut inner) = tampered.integrity {
        inner.release_version = "0.1.0-evil".into();
    }
    assert!(matches!(
        verify_descriptor(&tampered),
        Err(DiscoveryError::InvalidDescriptor(_))
    ));
    Ok(())
}

#[test]
fn rejects_tampered_binary_disabled_sandbox_tee_none_and_bad_quotes()
-> Result<(), Box<dyn std::error::Error>> {
    let good = [0xaa_u8; 32];
    let allow = ApprovedBinaryAllowlist::new([good]);
    let ok_p = make_peer(0x21, 'B', Some(att(good, true, None)))?;
    let bad_bin = make_peer(0x31, 'C', Some(att([0xee; 32], true, None)))?;
    let no_sb = make_peer(0x41, 'D', Some(att(good, false, None)))?;
    let bad_tee = TeeAttestation {
        kind: TeeKind::IntelTdx,
        measurement_hex: hex::encode([0x11_u8; 48]),
        quote_b64: "dGR4".into(),
        report_data_hex: hex::encode([0x99_u8; 32]),
    };
    let tee_none = TeeAttestation {
        kind: TeeKind::None,
        measurement_hex: String::new(),
        quote_b64: String::new(),
        report_data_hex: String::new(),
    };
    let bad_tee_p = make_peer(0x51, 'E', Some(att(good, true, Some(bad_tee.clone()))))?;
    let tee_none_p = make_peer(0x61, 'F', Some(att(good, true, Some(tee_none))))?;
    for rejected in [&bad_bin, &no_sb, &bad_tee_p, &tee_none_p] {
        assert!(matches!(
            verify_attestation(rejected, &allow),
            Err(DiscoveryError::IntegrityFailed(_))
        ));
    }
    assert!(verify_attestation(&ok_p, &allow.clone().with_require_tee(true)).is_err());
    let (ed, ml) = (&bad_tee_p.pubkey_ed25519, &bad_tee_p.pubkey_mldsa65);
    assert!(verify_report_data_binding(ed, ml, &good, &bad_tee).is_err());
    let dir = PeerDirectory::new(vec![ok_p.clone(), bad_bin, no_sb, bad_tee_p])
        .with_approved_hashes(allow);
    let verified = dir.query_verified_disjoint_operators(4);
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0].onion_address, ok_p.onion_address);
    Ok(())
}
