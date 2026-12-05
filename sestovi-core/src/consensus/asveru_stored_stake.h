// SPDX-License-Identifier: MIT
#pragma once
#include <consensus/asveru_block_signature.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <arith_uint256.h>
#include <pow.h>
namespace asveru::consensus {
// Authenticate stored data; not a proof of stake eligibility.
inline bool check_stored_stake_block(const CBlock& block, const Consensus::Params& params)
{
    if (block.vtx.size() < 2 || !block.vtx[0] || !block.vtx[1] ||
        !block.vtx[0]->IsCoinBase() || !block.IsProofOfStake() ||
        block.vtx[0]->vout.size() != 1 || !block.vtx[0]->vout[0].IsEmpty()) return false;
    const bool v2 = block.GetBlockTime() > params.asveru_protocol_v2_time &&
                    block.GetBlockTime() != 1739371452;
    if (v2 && block.nVersion < 7) return false;
    const auto time = block.vtx[1]->nTime ? block.vtx[1]->nTime : block.nTime;
    if (time != block.nTime || (v2 && (time & params.asveru_stake_timestamp_mask))) return false;
    const auto& limit = v2 ? params.asveru_pos_limit_v2 : params.asveru_pos_limit;
    if (!DeriveTarget(block.nBits, limit)) return false;
    for (size_t i = 2; i < block.vtx.size(); ++i) {
        if (!block.vtx[i] || block.vtx[i]->IsCoinBase() || block.vtx[i]->IsCoinStake()) return false;
    }
    bool mutated{false};
    return BlockMerkleRoot(block, &mutated) == block.hashMerkleRoot &&
           !mutated && check_block_signature(block);
}
} // namespace asveru::consensus
