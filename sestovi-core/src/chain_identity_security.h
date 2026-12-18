#ifndef AURZOLA_CHAIN_IDENTITY_SECURITY_H
#define AURZOLA_CHAIN_IDENTITY_SECURITY_H

#include <bitcoin-build-config.h>
#include <arith_uint256.h>
#include <chain.h>
#include <uint256.h>

#include <cstdint>
#include <string_view>

namespace aurzola::security {

// Local block-template policy, not a new block validity or consensus rule.
struct ChainIdentityPolicy {
    int buried_anchor_height;
    std::string_view genesis_hash;
    std::string_view block1_hash;
    std::string_view buried_anchor_hash;
    std::string_view minimum_chainwork;
    bool production_block_creation_enabled;
};

// Sestovi historical anchor corroborated by operator RPC evidence from T620,
// Node01 and Contabo at their common height 31319 on 2026-12-18.
// Full-script replay and isolated wallet/producer qualification were accepted
// at 8a1a79f. Only the distinct runnable profile can authorize production.
inline constexpr ChainIdentityPolicy MAINNET_CHAIN_IDENTITY_POLICY{
    /* buried_anchor_height = */ 22339,
    /* genesis_hash = */ "000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee",
    /* block1_hash = */ "381e0b6ab223358f91579a4b60c661701741ae29fd53f0cc480006e6fdcfacb0",
    /* buried_anchor_hash = */ "0d623eb2b5d8d66b6ba280a9828da566fe43edd607144151f02322db7cc4397b",
    /* minimum_chainwork = */ "000000000000000000000000000000000000000000000000349818f2431d5788",
    /* production_block_creation_enabled = */ SESTOVI_PRODUCTION_CANDIDATE != 0,
};

// Caller holds cs_main when inspecting live indexes. A fresh or partially
// synced node may continue syncing, but every available known-height anchor
// must agree. This is a local startup/producer check, not chain selection.
inline bool MatchesKnownHistory(const ChainIdentityPolicy& policy, const CBlockIndex* tip)
{
    if (policy.buried_anchor_height < 1) return false;

    const auto genesis_hash = uint256::FromHex(policy.genesis_hash);
    const auto block1_hash = uint256::FromHex(policy.block1_hash);
    const auto anchor_hash = uint256::FromHex(policy.buried_anchor_hash);
    const auto work = uint256::FromHex(policy.minimum_chainwork);
    if (!genesis_hash || !block1_hash || !anchor_hash || !work ||
        genesis_hash->IsNull() || block1_hash->IsNull() ||
        anchor_hash->IsNull() || work->IsNull()) return false;

    if (!tip) return true; // no connected blocks yet; not producer-ready
    if (tip->nHeight < 0) return false;
    const auto matches = [](const CBlockIndex* index, const uint256& expected) {
        return index && index->phashBlock && index->GetBlockHash() == expected;
    };
    if (!matches(tip->GetAncestor(0), *genesis_hash)) return false;
    if (tip->nHeight >= 1 && !matches(tip->GetAncestor(1), *block1_hash)) return false;
    if (tip->nHeight < policy.buried_anchor_height) return true;
    const auto* anchor = tip->GetAncestor(policy.buried_anchor_height);
    return matches(anchor, *anchor_hash) &&
           anchor->nChainWork >= UintToArith256(*work) &&
           tip->nChainWork >= UintToArith256(*work);
}

// Producers additionally require the complete historical anchor, a real
// connected peer and readiness. The compile-time profile alone is not consent.
inline bool CanCreateProductionBlock(const ChainIdentityPolicy& policy,
                                     const CBlockIndex* tip, bool initial_download,
                                     bool has_peer)
{
    return policy.production_block_creation_enabled && !initial_download &&
        has_peer && tip && tip->nHeight >= policy.buried_anchor_height &&
        MatchesKnownHistory(policy, tip);
}

// Local, explicitly opted-in recovery for one independently corroborated parent.
// This never changes IBD state, chain selection, proof of work or block validity.
struct StaleTipRecoveryPolicy {
    int height;
    std::string_view hash;
    std::string_view chainwork;
};
inline constexpr StaleTipRecoveryPolicy MAINNET_STALE_TIP_RECOVERY{
    -1,
    "",
    "",
};

// Caller holds cs_main. The temporary recovery exception applies only to mining
// on this exact fully validated parent, never to a different or unknown tip.
inline bool CanRecoverStaleTip(const ChainIdentityPolicy& identity,
                               const StaleTipRecoveryPolicy& recovery,
                               const CBlockIndex* tip, const CBlockIndex* best_header,
                               bool loading, bool has_peer, bool opted_in, int64_t now)
{
    if (!opted_in || loading || !tip || tip != best_header ||
        tip->nHeight != recovery.height || !tip->phashBlock ||
        !tip->IsValid(BLOCK_VALID_SCRIPTS) ||
        tip->GetBlockTime() > now - 2 * 60 * 60 ||
        tip->GetBlockTime() < now - 7 * 24 * 60 * 60) return false;
    const auto hash = uint256::FromHex(recovery.hash);
    const auto work = uint256::FromHex(recovery.chainwork);
    return hash && work && !hash->IsNull() && !work->IsNull() &&
           tip->GetBlockHash() == *hash && tip->nChainWork == UintToArith256(*work) &&
           CanCreateProductionBlock(identity, tip, /*initial_download=*/false, has_peer);
}

} // namespace aurzola::security

#endif // AURZOLA_CHAIN_IDENTITY_SECURITY_H
