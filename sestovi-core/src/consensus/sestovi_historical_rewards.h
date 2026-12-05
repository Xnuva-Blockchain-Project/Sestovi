// SPDX-License-Identifier: MIT
#pragma once
#include <consensus/amount.h>
namespace sestovi::monetary {
constexpr CAmount WorkSubsidy() noexcept { return 40 * COIN; }
constexpr CAmount StakeSubsidy(int height, int last_pow_height) noexcept
{
    return height > last_pow_height ? 0 : 14 * COIN;
}
} // namespace sestovi::monetary
