// SPDX-License-Identifier: MIT
#pragma once
#include <consensus/amount.h>
#include <cstddef>
namespace sestovi::monetary {
constexpr CAmount WorkSubsidy() noexcept { return 40 * COIN; }
constexpr CAmount StakeSubsidy(int height, int last_pow_height) noexcept
{
    return height > last_pow_height ? 0 : 14 * COIN;
}
// Subtraction avoids signed overflow when fees plus subsidy exceed MAX_MONEY.
constexpr bool RewardWithinLimit(CAmount claim, CAmount fees, CAmount subsidy) noexcept
{
    return fees >= 0 && subsidy >= 0 && (claim <= fees || claim - fees <= subsidy);
}
// Legacy Zeus V3.1: (1 + serialized bytes / 1000) * 100000.
constexpr CAmount HistoricalMinimumFee(std::size_t bytes) noexcept
{
    constexpr CAmount unit = 100000;
    const auto units = bytes / 1000 + 1;
    return units > static_cast<uint64_t>(MAX_MONEY / unit) ? MAX_MONEY : static_cast<CAmount>(units) * unit;
}
} // namespace sestovi::monetary
