// SPDX-License-Identifier: MIT
#pragma once
#include "validation.hpp"
#include <array>
#include <optional>

namespace profundus::wallet {
using tx::Bytes;
using tx::Digest;
// Laboratory envelope, not a wallet database record or approved backup format.
// magic(4) | chain(32) | key commitment(32) | nonce(12) | ciphertext(64) | tag(16).
inline constexpr std::size_t ENVELOPE_BYTES = 160;
using Envelope = std::array<std::uint8_t, ENVELOPE_BYTES>;
struct PublicPair {
    Digest classical;
    std::array<std::uint8_t, pq::PUBLIC_KEY_BYTES> post_quantum;
    Digest commitment;
};
struct Created {
    PublicPair public_pair;
    Envelope encrypted;
};
// Caller supplies a dedicated, independently generated 32-byte high-entropy
// wrapping key for each record, NOT a password, legacy wallet key or seed.
// The caller retains ownership and protection of that wrapping key.
// These APIs do not persist anything, generate addresses or authorize migration.
[[nodiscard]] std::optional<Created> generate(const Digest& chain, Bytes wrapping_key) noexcept;
[[nodiscard]] std::optional<PublicPair> recover_public(const Digest& chain,
    const Digest& expected_commitment, Bytes wrapping_key, Bytes envelope) noexcept;
// Laboratory signing only. The caller is responsible for authenticated spending
// intent and explicit approval. The function reconstructs both private keys,
// rechecks their public commitment, and returns a witness only if both sign.
[[nodiscard]] std::optional<std::vector<std::uint8_t>> sign_candidate(
    const Digest& chain, const Digest& expected_commitment, const Digest& spending,
    Bytes wrapping_key, Bytes envelope) noexcept;
} // namespace profundus::wallet
