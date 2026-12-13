//! Pre-Production Security Audit v2 regression tests for `p2p-discovery` (V2-C08, V2-C14).

use base64::{Engine as _, engine::general_purpose::STANDARD};
use p2p_discovery::{
    ApprovedBinaryAllowlist, DiscoveryError, KAWAUSO_NETWORK_REALM, NodeIntegrityAttestation,
    PeerDirectory, PeerRoleFlags, SEV_SNP_REPORT_LEN, SignedPeerDescriptor, TDX_QUOTE_MIN_LEN,
    TeeAttestation, TeeKind, TeeSignatureVerifier, expected_tee_report_data, onion_v3_from_ed25519,
    parse_and_validate_tee_quote, sign_descriptor, validate_seed_onion_url,
    verify_sandbox_and_tee_with_verifier,
};
use pqc_auth::HybridKeypair;

struct MockTee(bool);
impl TeeSignatureVerifier for MockTee {
    fn verify_tee_signature(&self, _kind: TeeKind, _quote_bytes: &[u8]) -> bool {
        self.0
    }
}

fn snp_quote(rd: &[u8; 32], m: &[u8; 48], policy: u64) -> String {
    let mut raw = vec![0_u8; SEV_SNP_REPORT_LEN];
    raw[0..4].copy_from_slice(&2_u32.to_le_bytes());
    raw[0x08..0x10].copy_from_slice(&policy.to_le_bytes());
    raw[0x50..0x70].copy_from_slice(rd);
    raw[0x90..0xC0].copy_from_slice(m);
    raw[0x2A0..0x2E8].fill(0x11);
    raw[0x2E8..0x330].fill(0x22);
    STANDARD.encode(raw)
}

fn tdx_quote(rd: &[u8; 32], m: &[u8; 48], td_attr: u64) -> String {
    let mut raw = vec![0_u8; TDX_QUOTE_MIN_LEN];
    raw[0..2].copy_from_slice(&4_u16.to_le_bytes());
    raw[4..8].copy_from_slice(&0x0000_0081_u32.to_le_bytes());
    raw[0xA8..0xB0].copy_from_slice(&td_attr.to_le_bytes());
    raw[0xB8..0xE8].copy_from_slice(m);
    raw[0x238..0x258].copy_from_slice(rd);
    raw[0x278..0x27C].copy_from_slice(&64_u32.to_le_bytes());
    raw[0x27C..0x27C + 64].fill(0x33);
    STANDARD.encode(raw)
}

fn peer(
    seed: u8,
    epoch: u64,
    sub_ch: char,
    integrity: Option<NodeIntegrityAttestation>,
) -> Result<SignedPeerDescriptor, Box<dyn std::error::Error>> {
    let kp = HybridKeypair::from_seeds(&[seed; 32], &[seed.wrapping_add(1); 32]);
    let mut d = SignedPeerDescriptor {
        network_realm: KAWAUSO_NETWORK_REALM.into(),
        onion_address: onion_v3_from_ed25519(&kp.public_key().ed25519),
        roles: PeerRoleFlags::all_uniform(),
        epoch_unix: epoch,
        xmr_subaddress: Some(format!("8{}", sub_ch.to_string().repeat(94))),
        minor_index: Some(1),
        erc5564_stealth_meta_key: None,
        pubkey_ed25519: [0; 32],
        pubkey_mldsa65: Vec::new(),
        signature_hybrid: Vec::new(),
        integrity,
    };
    sign_descriptor(&kp, &mut d)?;
    Ok(d)
}

fn mk_att(bin: [u8; 32], tee: Option<TeeAttestation>) -> NodeIntegrityAttestation {
    NodeIntegrityAttestation {
        release_version: "0.1.0".into(),
        binary_sha256: bin,
        landlock_active: true,
        seccomp_active: true,
        ram_only: true,
        tee,
    }
}

#[test]
fn tee_debug_flags_rejected_and_verifier_required() -> Result<(), Box<dyn std::error::Error>> {
    let kp = HybridKeypair::from_seeds(&[0x15; 32], &[0x16; 32]);
    let pk = kp.public_key();
    let (bin, meas) = ([0xaa_u8; 32], [0xbb_u8; 48]);
    let rd = expected_tee_report_data(&pk.ed25519, &pk.mldsa65, &bin);
    assert!(
        parse_and_validate_tee_quote(TeeKind::AmdSevSnp, &snp_quote(&rd, &meas, 1 << 19)).is_err()
    );
    assert!(parse_and_validate_tee_quote(TeeKind::AmdSevSnp, &snp_quote(&rd, &meas, 0)).is_ok());
    assert!(
        parse_and_validate_tee_quote(TeeKind::IntelTdx, &tdx_quote(&rd, &meas, 1 << 0)).is_err()
    );
    let ok_tdx = tdx_quote(&rd, &meas, 0);
    assert!(parse_and_validate_tee_quote(TeeKind::IntelTdx, &ok_tdx).is_ok());
    let att = mk_att(
        bin,
        Some(TeeAttestation {
            kind: TeeKind::IntelTdx,
            measurement_hex: hex::encode(meas),
            quote_b64: ok_tdx,
            report_data_hex: hex::encode(rd),
        }),
    );
    let d = peer(0x15, 200, 'A', Some(att.clone()))?;
    assert!(verify_sandbox_and_tee_with_verifier(&d, &att, None).is_err());
    assert!(verify_sandbox_and_tee_with_verifier(&d, &att, Some(&MockTee(false))).is_err());
    verify_sandbox_and_tee_with_verifier(&d, &att, Some(&MockTee(true)))?;
    Ok(())
}

#[test]
fn directory_enforces_integrity_before_state_and_fails_closed_on_none()
-> Result<(), Box<dyn std::error::Error>> {
    let (good_bin, bad_bin) = ([0x11_u8; 32], [0x99_u8; 32]);
    let dir = PeerDirectory::new(Vec::new())
        .with_approved_hashes(ApprovedBinaryAllowlist::new([good_bin]));
    let bad_p = peer(0x21, 500, 'Z', Some(mk_att(bad_bin, None)))?;
    assert!(matches!(
        dir.ingest_at(&bad_p, 600),
        Err(DiscoveryError::IntegrityFailed(_))
    ));
    let good_p = peer(0x21, 400, 'Z', Some(mk_att(good_bin, None)))?;
    dir.ingest_at(&good_p, 600)?;
    let stale_y = peer(0x21, 350, 'Y', Some(mk_att(good_bin, None)))?;
    assert!(matches!(
        dir.ingest_at(&stale_y, 600),
        Err(DiscoveryError::StaleEpoch)
    ));
    dir.ingest_at(&peer(0x21, 450, 'Y', Some(mk_att(good_bin, None)))?, 600)?;
    let open_dir = PeerDirectory::new(vec![peer(0x31, 400, 'W', None)?]);
    assert!(open_dir.query_verified_disjoint_operators(4).is_empty());
    for bad in [
        "https://example.com",
        "http://127.0.0.1:8081",
        &format!("https://{}", good_p.onion_address),
        &format!("http://{}/extra", good_p.onion_address),
        &format!("http://{}#frag", good_p.onion_address),
    ] {
        assert!(validate_seed_onion_url(bad).is_err());
    }
    assert!(validate_seed_onion_url(&format!("http://{}", good_p.onion_address)).is_ok());
    Ok(())
}
