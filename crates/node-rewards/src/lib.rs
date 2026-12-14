//! Unlinkable pay-per-work XMR node rewards, blind vouchers, HOPR tickets, and uniform selector.

pub mod error;
pub mod hedged;
pub mod isolation;
pub mod network_effect;
pub mod nullifiers;
mod offline_fee_types;
pub mod offline_fees;
mod operator_cap;
mod privacy_pool_fee;
pub mod quorum;
pub mod reputation;
mod reputation_digest;
mod reputation_weights;
pub mod selector;
pub mod split;
mod ticket_codec;
pub mod tickets;
pub mod voucher_registry;
pub mod vouchers;
pub mod xmr_payout;
pub mod xmr_subaddr;

pub use error::RewardError;
pub use hedged::{
    HedgedRaceConfig, NullifierReadStatus, failover_zk_exit_node, plan_parallel_tranche_nodes,
    select_hedged_racers, update_candidate_ema,
};
pub use isolation::{IsolatedCircuitAssignment, select_isolated_circuit_nodes};
pub use network_effect::{
    SwarmComparisonReport, SwarmHealthSnapshot, anonymity_set_bits, compare_swarm_snapshots,
    daily_operator_pool_usd, hedged_race_speedup,
};
pub use nullifiers::{DEFAULT_MAX_NULLIFIERS, NullifierCache};
pub use offline_fees::{
    ClientEnforcedFeePlan, LiFiDistributionFee, OfflineFeeInputs, RelayAppFee,
    build_client_enforced_fee_plan,
};
pub use operator_cap::is_canonical_operator_id;
pub use p2p_discovery::PeerRoleFlags;
pub use quorum::{
    DEFAULT_QUARANTINE_TTL, OperatorObservation, OperatorQuarantine, QuorumVerdict,
    resolve_quorum_consensus,
};
pub use reputation::{
    DROPPED_TRANCHE_PENALTY, LANDLOCK_BONUS, MAX_REPUTATION_MULTIPLIER, MAX_REPUTATION_TTL_SECS,
    RealmReputationRecord, ReputationMetrics, TEE_BONUS, UNATTESTED_REPUTATION_MULTIPLIER,
    compute_keyed_reputation_mac, compute_reputation_digest, reputation_multiplier,
    reputation_multiplier_verified, reputation_weighted_traffic_bps,
    reputation_weighted_traffic_bps_verified,
};
pub use selector::{
    MAX_NODE_TRAFFIC_BPS, MIN_UPTIME_BPS, NodeCandidate, capped_traffic_weights_bps,
    raw_node_score, select_weighted_node,
};
pub use split::{
    DEEP_POOL_DEFAULT_FEE_BPS, DEEP_POOL_WHALE_FEE_BPS, STREAM_DEFAULT_FEE_BPS,
    STREAM_WHALE_FEE_BPS, WHALE_FEE_THRESHOLD_CENTS, WorkFeeAllocation, allocate_work_fees,
    flat_fee_bps_for_order,
};
pub use tickets::{
    MAX_TICKET_TTL_SECS, ProbabilisticTicket, TICKET_NULLIFIER_TTL, TICKET_PPM_SCALE,
    TicketOutcome, issue_probabilistic_ticket, verify_and_redeem_ticket,
};
pub use vouchers::{
    BlindWorkVoucher, MAX_VOUCHER_TTL_SECS, PrivacyPoolFeeBinding, VOUCHER_NULLIFIER_TTL,
    VoucherKeysetRegistry, bind_privacy_pool_relay_fee, hash_to_curve, mint_signed_voucher,
    verify_and_redeem_voucher,
};
pub use xmr_payout::{
    NodeRole, SignedNodeAnnouncement, announcement_canonical_bytes, derived_operator_id,
    verify_and_claim_announcement, verify_and_claim_announcement_for_realm,
};
pub use xmr_subaddr::{
    XmrDestinationOutput, build_xmr_multi_outputs, derive_view_only_subaddress_keys,
    sample_subaddress_minor_index,
};
