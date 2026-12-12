// SPDX-License-Identifier: MIT
// Historical Zeus producer staging. No wallet scheduler or network submission.
#pragma once
#include <coins.h>
#include <consensus/sestovi_historical_rewards.h>
#include <primitives/block.h>
#include <pubkey.h>
#include <script/solver.h>
#include <optional>

namespace sestovi::producer {
// As in the original wallet, return principal plus the permissible subsidy
// and fees to a P2PK output following the empty coinstake marker.
// No Uminta issuance, donation or activation rules are imported.
inline std::optional<CMutableTransaction> BuildUnsignedStakeReward(
    int height, int last_pow_height, int maturity, uint32_t time,
    const COutPoint& kernel, const Coin& principal, const CPubKey& pubkey,
    CAmount fees)
{
    if (height <= 0 || maturity <= 0 || kernel.IsNull() || principal.IsSpent() ||
        principal.out.nValue <= 0 || !pubkey.IsFullyValid() || !time ||
        int64_t{height} - principal.nHeight < maturity ||
        principal.historical_tx_time > time) return {};
    const auto reward = xnuva::amount::CheckedAdd(
        sestovi::monetary::StakeSubsidy(height, last_pow_height), fees, MAX_MONEY);
    if (!reward) return {};
    const auto total = xnuva::amount::CheckedAdd(principal.out.nValue, *reward, MAX_MONEY);
    if (!total) return {};
    CMutableTransaction tx;
    // Explicit historical v1 encoding; v2 omitted-time production remains a
    // separate compatibility decision.
    tx.version = 1;
    tx.nTime = time;
    tx.vin.emplace_back(kernel);
    tx.vout.emplace_back(0, CScript{});
    tx.vout.emplace_back(*total, GetScriptForRawPubKey(pubkey));
    return tx;
}
} // namespace sestovi::producer
