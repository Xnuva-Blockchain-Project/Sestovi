// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <memory>
#include <span>

namespace profundus::pq {
using Bytes = std::span<const std::uint8_t>;
inline constexpr std::size_t PUBLIC_KEY_BYTES = 1952;
inline constexpr std::size_t SIGNATURE_BYTES = 3309;
// Candidate API bound, not a consensus limit.
inline constexpr std::size_t MAX_MESSAGE_BYTES = 4096;
enum class Result { valid, invalid, malformed, operational_error };

class Provider final {
    struct Impl;
    std::unique_ptr<Impl> impl;
public:
    Provider();
    ~Provider();
    Provider(const Provider&) = delete;
    Provider& operator=(const Provider&) = delete;
    // Availability is not qualification or a known-answer self-test.
    [[nodiscard]] bool ready() const noexcept;
    // Pure ML-DSA-65, empty context, raw message. No alternate suite or fallback.
    // Use separate Provider instances per worker pending concurrency review.
    [[nodiscard]] Result verify(Bytes public_key, Bytes message,
                                Bytes signature) const noexcept;
};
} // namespace profundus::pq
