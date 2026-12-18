// SPDX-License-Identifier: MIT
#pragma once
#include <consensus/asveru_stake_validation.h>
#include <functional>
#include <optional>
class CPubKey;
class ChainstateManager;
namespace sestovi::producer {
using InputSigner = std::function<bool(CMutableTransaction&)>;
using BlockSigner = std::function<bool(const uint256&, std::vector<unsigned char>&)>;
using WitnessCommitmentBuilder = std::function<void(CBlock&)>;
// Evidence-only single-input, empty-mempool candidate construction. Call with
// cs_main held, a current authenticated parent view and wallet-owned signers.
// Never publishes, submits, or changes chainstate.
std::optional<CBlock> BuildSignedStakeCandidate(
    const CBlockIndex& parent, const CCoinsViewCache& view,
    const Consensus::Params& params, int32_t block_version, uint32_t time,
    const COutPoint& kernel, const CPubKey& pubkey,
    const asveru::consensus::StakeOriginReader& origin,
    const InputSigner& sign_input, const BlockSigner& sign_block,
    const WitnessCommitmentBuilder& witness_commitment = {})
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
// Future local admission entry point; never called by validation-only controls.
// Both callbacks must be nonblocking readiness checks safe under
// cs_main. Session checks wallet authorization and cancellation; peer_ready
// checks current peer availability, not a stale bool captured at construction.
// Chainstate admission independently checks current parent and full validity.
bool SubmitAuthenticatedStakeCandidate(
    ChainstateManager& manager, const CBlock& block,
    const std::function<bool()>& session_guard,
    const std::function<bool()>& peer_ready)
    LOCKS_EXCLUDED(::cs_main);
}
