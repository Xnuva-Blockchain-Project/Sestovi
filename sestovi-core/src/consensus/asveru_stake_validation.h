// SPDX-License-Identifier: MIT
// Historical Hopium stake rules: legacy-source/src/pos.cpp.
// Native parent-view validation consumer; historical replay remains required.
#pragma once
#include <chain.h>
#include <coins.h>
#include <script/interpreter.h>
#include <xnuva/host.hpp>
#include <algorithm>
#include <functional>
#include <optional>

namespace asveru::consensus {
using StakeHash = xnuva::pos::Hash;
inline StakeHash stake_bytes(const uint256& value)
{
    StakeHash result{};
    std::copy(value.begin(),value.end(),result.begin());
    return result;
}

// Hopium uses the first coinstake input's transaction ID as the kernel
// for the next stake modifier; PoW uses the historical block ID.
inline std::optional<uint256> next_stake_modifier(
    const CBlock& block,const CBlockIndex* parent,
    const std::optional<uint256>& previous)
{
    if (!parent) {
        if (!block.hashPrevBlock.IsNull() || previous) return {};
        return uint256{};
    }
    if (!previous || block.hashPrevBlock!=parent->GetBlockHash() ||
        block.vtx.empty() || !block.vtx[0] ||
        (block.vtx.size()>1 && !block.vtx[1])) return {};
    const auto kernel=block.IsProofOfStake()
        ? block.vtx[1]->vin[0].prevout.hash.ToUint256() : block.GetHash();
    const auto bytes=xnuva::pos::modifier(stake_bytes(kernel),stake_bytes(*previous));
    uint256 result;
    std::copy(bytes.begin(),bytes.end(),result.begin());
    return result;
}

// The origin reader must obtain the original transaction from the validated
// ancestor block itself (or equivalent authenticated index), not a wallet cache.
struct StakeOrigin {
    CTransactionRef transaction;
    uint256 block_id;
};
using StakeOriginReader = std::function<std::optional<StakeOrigin>(
    const CBlockIndex&,const COutPoint&)>;
struct StakePolicy {
    int64_t maturity;
    int64_t protocol_v2_time;
    uint32_t timestamp_mask;
};

class NativeStakeHost final : public xnuva::pos::Host {
    const CBlockIndex& parent_;
    const CCoinsViewCache& view_;
    const CTransaction& tx_;
    const uint32_t expected_bits_;
    const StakeOriginReader& origin_;
    bool matches(const xnuva::pos::StakeContext& c) const {
        return c.parent==stake_bytes(parent_.GetBlockHash()) &&
            c.txid==stake_bytes(tx_.vin[0].prevout.hash.ToUint256()) &&
            c.output==tx_.vin[0].prevout.n;
    }
public:
    NativeStakeHost(const CBlockIndex& parent,const CCoinsViewCache& view,
                    const CTransaction& tx,uint32_t expected_bits,
                    const StakeOriginReader& origin)
        :parent_(parent),view_(view),tx_(tx),expected_bits_(expected_bits),origin_(origin){}
    std::optional<xnuva::pos::StakeOutput> lookup(
        const StakeHash& parent,const StakeHash& txid,uint32_t output) const override
    {
        if (!tx_.IsCoinStake() || parent!=stake_bytes(parent_.GetBlockHash()) ||
            view_.GetBestBlock()!=parent_.GetBlockHash()) return {};
        const auto& prevout=tx_.vin[0].prevout;
        if (txid!=stake_bytes(prevout.hash.ToUint256()) || output!=prevout.n) return {};
        const auto& coin=view_.AccessCoin(prevout);
        if (coin.IsSpent() || coin.out.nValue<=0 ||
            coin.nHeight>static_cast<uint32_t>(parent_.nHeight)) return {};
        const auto* ancestor=parent_.GetAncestor(static_cast<int>(coin.nHeight));
        if (!ancestor) return {};
        const auto record=origin_(*ancestor,prevout);
        if (!record || !record->transaction || record->block_id!=ancestor->GetBlockHash() ||
            record->transaction->GetHash()!=prevout.hash ||
            output>=record->transaction->vout.size() ||
            record->transaction->vout[output]!=coin.out) return {};
        return xnuva::pos::StakeOutput{coin.nHeight,coin.out.nValue,
            record->transaction->nTime,ancestor->nTime};
    }
    bool verify_signature(const xnuva::pos::StakeContext& c) const override
    {
        if (!tx_.IsCoinStake() || !matches(c) ||
            view_.GetBestBlock()!=parent_.GetBlockHash()) return false;
        const auto& input=tx_.vin[0];
        const auto& coin=view_.AccessCoin(input.prevout);
        if (coin.IsSpent()) return false;
        // Legacy kernel signature rule; full contextual script checks and
        // the block signature are separately mandatory.
        return VerifyScript(input.scriptSig,coin.out.scriptPubKey,
            &input.scriptWitness,SCRIPT_VERIFY_NONE,
            TransactionSignatureChecker(&tx_,0,coin.out.nValue,MissingDataBehavior::FAIL));
    }
    bool verify_target(const xnuva::pos::StakeContext& c) const override
    {
        return tx_.IsCoinStake() && matches(c) && expected_bits_!=0 && c.bits==expected_bits_;
    }
};

// Must be called with the parent view before any candidate spends are applied,
// a modifier derived from validated chain history, and the independently
// calculated historical PoS difficulty. Missing context is not accepted.
inline xnuva::pos::StakeResult check_native_stake(
    const CBlock& block,const CBlockIndex* parent,const CCoinsViewCache& view,
    const std::optional<uint256>& modifier,const std::optional<uint32_t>& expected_bits,
    const StakePolicy& policy,const StakeOriginReader& origin)
{
    using namespace xnuva::pos;
    if (!parent || parent->nHeight<0 || !modifier || !expected_bits ||
        !origin || block.vtx.size()<2 || !block.vtx[1] || !block.IsProofOfStake() ||
        block.hashPrevBlock!=parent->GetBlockHash() ||
        view.GetBestBlock()!=parent->GetBlockHash()) return StakeResult::invalid_context;
    const auto& tx=*block.vtx[1];
    // Legacy ConnectBlock uses the coinstake time, or the block time when
    // the transaction omits it. The caller must preserve the V3 activation gate.
    const uint32_t time=tx.nTime?tx.nTime:block.nTime;
    const auto& prevout=tx.vin[0].prevout;
    const StakeContext context{stake_bytes(parent->GetBlockHash()),stake_bytes(*modifier),
        stake_bytes(prevout.hash.ToUint256()),prevout.n,time,block.nTime,block.nBits,
        static_cast<int64_t>(parent->nHeight)+1,policy.maturity,
        block.GetBlockTime()>policy.protocol_v2_time && block.GetBlockTime()!=1738936390,
        policy.timestamp_mask};
    const NativeStakeHost host(*parent,view,tx,*expected_bits,origin);
    return check_candidate(host,context);
}
} // namespace asveru::consensus
