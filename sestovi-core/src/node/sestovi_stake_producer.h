// SPDX-License-Identifier: MIT
#pragma once
#include <consensus/asveru_stake_validation.h>
#include <functional>
#include <optional>
class CPubKey;
namespace sestovi::producer {
using InputSigner = std::function<bool(CMutableTransaction&)>;
using BlockSigner = std::function<bool(const uint256&, std::vector<unsigned char>&)>;
// Evidence-only single-input, empty-mempool candidate construction. Call with
// cs_main held, a current authenticated parent view and wallet-owned signers.
// Never publishes, submits, or changes chainstate.
std::optional<CBlock> BuildSignedStakeCandidate(
    const CBlockIndex& parent, const CCoinsViewCache& view,
    const Consensus::Params& params, int32_t block_version, uint32_t time,
    const COutPoint& kernel, const CPubKey& pubkey,
    const asveru::consensus::StakeOriginReader& origin,
    const InputSigner& sign_input, const BlockSigner& sign_block)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
}
