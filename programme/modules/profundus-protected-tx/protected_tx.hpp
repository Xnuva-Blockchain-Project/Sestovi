// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace profundus::tx {
using Bytes = std::span<const std::uint8_t>;
using Digest = std::array<std::uint8_t, 32>;
inline constexpr std::size_t WITNESS_BYTES = 5366;
inline constexpr std::size_t MAX_RECORDS = 4096;
inline constexpr std::size_t MAX_SCRIPT = 10000;
inline constexpr std::size_t MAX_PREIMAGE = 1024 * 1024;
// These are D3 candidate limits, not approved consensus constants.
enum class Result { ok, malformed, mismatch, operational_error };
struct WitnessView {
    Bytes classical_key, pq_key, classical_signature, pq_signature;
};
// Returned spans borrow raw; caller must keep it alive and immutable.
[[nodiscard]] std::optional<WitnessView> parse_witness(Bytes raw) noexcept;
[[nodiscard]] std::optional<std::vector<std::uint8_t>> encode_witness(const WitnessView& witness);
[[nodiscard]] Result key_commitment(Bytes classical, Bytes pq, Digest& out) noexcept;
// Structural/key binding only. Success does NOT authorize spending.
[[nodiscard]] Result matches_output(Bytes program, Bytes raw) noexcept;

struct Prevout {
    Digest txid; // D3 lab byte order; chain adapter must explicitly convert.
    std::uint32_t index;
    std::uint64_t amount;
    Bytes script;
    std::uint32_t sequence;
};
struct Output {
    std::uint64_t amount;
    Bytes script;
};
// Prevouts MUST be sourced from authenticated coins by a future chain adapter.
[[nodiscard]] Result transaction_commitment(const Digest& chain, std::uint32_t version,
    std::span<const Prevout> inputs, std::span<const Output> outputs,
    std::uint32_t locktime, Digest& out) noexcept;
[[nodiscard]] Result spending_commitment(const Digest& transaction, std::uint32_t index,
    std::uint32_t input_count, Digest& out) noexcept;
// No default work cost or limit is chosen by this library.
[[nodiscard]] std::optional<std::uint64_t> charge(std::uint64_t used,
    std::uint64_t count, std::uint64_t cost, std::uint64_t limit) noexcept;
} // namespace profundus::tx
