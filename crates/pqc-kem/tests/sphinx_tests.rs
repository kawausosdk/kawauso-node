//! Tests for fixed-size 8192B PQ Sphinx onion packets and 2048B SURB reply envelopes.

use pqc_kem::{
    PqcKemError, SPHINX_HEADER_BYTES, SPHINX_PACKET_BYTES, SPHINX_SLOT_BYTES, SURB_REPLY_BYTES,
    SphinxHop, SphinxUnwrap, SurbEnvelope, build_sphinx_packet, generate_key_pair, open_surb_reply,
    seal_surb_reply, unwrap_sphinx_layer, unwrap_sphinx_layer_with_tag,
};

#[test]
fn three_hop_sphinx_preserves_constant_size_and_surb_reply() -> Result<(), PqcKemError> {
    let (dk1, ek1) = generate_key_pair();
    let (dk2, ek2) = generate_key_pair();
    let (dk3, ek3) = generate_key_pair();

    let surb = SurbEnvelope::generate("http://hop1aaaa22222222.onion:8081")?;
    let route = vec![
        SphinxHop {
            next_hop_onion: "http://hop2bbbb33333333.onion:8081".into(),
            xwing_ek: ek1,
        },
        SphinxHop {
            next_hop_onion: "http://hop3cccc44444444.onion:8081".into(),
            xwing_ek: ek2,
        },
        SphinxHop {
            next_hop_onion: String::new(),
            xwing_ek: ek3,
        },
    ];
    let payload = br#"{"kind":"asp_state_chunk_fetch","chunk_index":7}"#;
    let pkt0 = build_sphinx_packet(&route, payload, Some(&surb))?;
    assert_eq!(pkt0.bytes.len(), SPHINX_PACKET_BYTES);

    // Wrong key at hop 1 must fail closed.
    assert!(unwrap_sphinx_layer(&dk2, &pkt0).is_err());

    let SphinxUnwrap::Forward {
        next_hop_onion: next1,
        packet: pkt1,
    } = unwrap_sphinx_layer(&dk1, &pkt0)?
    else {
        return Err(PqcKemError::InvalidSphinx("expected Forward at hop 1"));
    };
    assert_eq!(next1, "http://hop2bbbb33333333.onion:8081");
    assert_eq!(pkt1.bytes.len(), SPHINX_PACKET_BYTES);

    let SphinxUnwrap::Forward {
        next_hop_onion: next2,
        packet: pkt2,
    } = unwrap_sphinx_layer(&dk2, &pkt1)?
    else {
        return Err(PqcKemError::InvalidSphinx("expected Forward at hop 2"));
    };
    assert_eq!(next2, "http://hop3cccc44444444.onion:8081");
    assert_eq!(pkt2.bytes.len(), SPHINX_PACKET_BYTES);

    let SphinxUnwrap::Final {
        payload: out_payload,
        surb: Some(exit_surb),
    } = unwrap_sphinx_layer(&dk3, &pkt2)?
    else {
        return Err(PqcKemError::InvalidSphinx("expected Final with SURB"));
    };
    assert_eq!(out_payload, payload);
    assert_eq!(exit_surb, surb);

    let reply = seal_surb_reply(&exit_surb, b"chunk-verified-bytes")?;
    assert_eq!(reply.bytes.len(), SURB_REPLY_BYTES);
    let opened = open_surb_reply(&surb, &reply)?;
    assert_eq!(&*opened, b"chunk-verified-bytes");

    // Hop-1 and Hop-2 ingress vs egress MUST share zero unblinded 32-byte slot windows.
    for (ingress, egress) in [(&pkt0, &pkt1), (&pkt1, &pkt2)] {
        let shifted_in = &ingress.bytes[SPHINX_SLOT_BYTES..SPHINX_HEADER_BYTES];
        let full_out = &egress.bytes[..SPHINX_HEADER_BYTES];
        assert_ne!(shifted_in, &full_out[..SPHINX_SLOT_BYTES * 2]);
        for chunk in shifted_in.chunks_exact(32) {
            assert!(!full_out.windows(32).any(|w| w == chunk));
        }
    }

    // Active tagging attack: flipping a bit in slot1, slot2, or body fails hop-1 MAC.
    for idx in [
        SPHINX_SLOT_BYTES + 10,
        SPHINX_SLOT_BYTES * 2 + 10,
        SPHINX_HEADER_BYTES + 10,
    ] {
        let mut tagged = pkt0.clone();
        tagged.bytes[idx] ^= 0x01;
        assert!(unwrap_sphinx_layer(&dk1, &tagged).is_err());
    }

    // Replay tag is deterministic per packet; SURB Debug redacts reply_key.
    let (_, tag_a) = unwrap_sphinx_layer_with_tag(&dk1, &pkt0)?;
    let (_, tag_b) = unwrap_sphinx_layer_with_tag(&dk1, &pkt0)?;
    assert_eq!(tag_a, tag_b);
    let dbg_str = format!("{surb:?}");
    assert!(dbg_str.contains("[REDACTED]") && !dbg_str.contains(&format!("{:?}", surb.reply_key)));
    Ok(())
}

#[test]
fn one_and_two_hop_sphinx_routes_roundtrip_cleanly() -> Result<(), PqcKemError> {
    let (dk1, ek1) = generate_key_pair();
    let (dk2, ek2) = generate_key_pair();

    let pkt1 = build_sphinx_packet(
        &[SphinxHop {
            next_hop_onion: String::new(),
            xwing_ek: ek1.clone(),
        }],
        b"one-hop",
        None,
    )?;
    let SphinxUnwrap::Final { payload, surb } = unwrap_sphinx_layer(&dk1, &pkt1)? else {
        return Err(PqcKemError::InvalidSphinx("expected Final"));
    };
    assert_eq!(payload, b"one-hop");
    assert!(surb.is_none());

    let pkt2 = build_sphinx_packet(
        &[
            SphinxHop {
                next_hop_onion: "http://hop2.onion".into(),
                xwing_ek: ek1,
            },
            SphinxHop {
                next_hop_onion: String::new(),
                xwing_ek: ek2,
            },
        ],
        b"two-hop",
        None,
    )?;
    let SphinxUnwrap::Forward { packet: mid, .. } = unwrap_sphinx_layer(&dk1, &pkt2)? else {
        return Err(PqcKemError::InvalidSphinx("expected Forward"));
    };
    let SphinxUnwrap::Final { payload: p2, .. } = unwrap_sphinx_layer(&dk2, &mid)? else {
        return Err(PqcKemError::InvalidSphinx("expected Final"));
    };
    assert_eq!(p2, b"two-hop");
    Ok(())
}
