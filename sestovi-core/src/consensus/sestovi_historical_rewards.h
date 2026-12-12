// SPDX-License-Identifier: MIT
#pragma once
#include <consensus/amount.h>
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
} // namespace sestovi::monetary
