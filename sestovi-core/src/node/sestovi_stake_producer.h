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
// Regtest submission exists only in the explicitly compiled local qualification
// profile, for the pinned Sestovi regtest identity. Mainnet additionally
// requires the runnable build profile and an explicit node startup opt-in.
bool IsLocalQualificationStakeRegtest(const ChainstateManager& manager);
bool StakeSubmissionPolicyEnabled(const ChainstateManager& manager, bool mainnet_opted_in = false);
// Caller holds cs_main; transport_ready means a real peer on mainnet or
// explicit disabled transport in the local qualification regtest profile.
bool StakeSubmissionPolicyReady(const ChainstateManager& manager,
    const CBlockIndex* tip, bool initial_download, bool transport_ready, bool mainnet_opted_in = false)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
// Local admission entry point; never called by validation-only controls.
// Both callbacks must be nonblocking readiness checks safe under cs_main.
// session_guard checks wallet authorization and cancellation; transport_ready
// rechecks current transport readiness, never a stale bool.
// Chainstate admission independently checks current parent and full validity.
bool SubmitAuthenticatedStakeCandidate(
    ChainstateManager& manager, const CBlock& block,
    const std::function<bool()>& session_guard,
    const std::function<bool()>& transport_ready,
    bool mainnet_opted_in = false)
    LOCKS_EXCLUDED(::cs_main);
}
