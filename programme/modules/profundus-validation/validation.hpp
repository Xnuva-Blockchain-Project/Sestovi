// SPDX-License-Identifier: MIT
#pragma once
#include "protected_tx.hpp"
#include "provider.hpp"
#include <secp256k1.h>
#include <functional>

namespace profundus::validation {
using tx::Bytes;
using tx::Digest;
// Synthetic fixture marker, NOT a valid assigned native witness program.
// Never expose it through address generation or production validation.
inline constexpr std::uint8_t FIXTURE_MARKER = 0xf0;
// Explicit research encoding. v2/32 is used ONLY for isolated regtest dry runs;
// it is not assigned, activated, or advertised as a production output type.
enum class LabEncoding { synthetic, regtest_v2 };
[[nodiscard]] constexpr bool known_encoding(LabEncoding e) noexcept {
    return e==LabEncoding::synthetic || e==LabEncoding::regtest_v2;
}
[[nodiscard]] constexpr bool protected_script(Bytes script,LabEncoding e) noexcept {
    return known_encoding(e) && script.size()==34 && script[1]==32 &&
        script[0]==(e==LabEncoding::synthetic?FIXTURE_MARKER:0x52);
}
enum class Result { no_protected_inputs, protected_inputs_valid, inactive,
    malformed, invalid_signature_or_key, over_budget, local_error };
struct InputAuthorization {
    Bytes witness; // exact serialized candidate stack for protected inputs
    bool empty_script_sig;
};
struct WorkBudget {
    std::uint64_t used, cost_per_protected_input, limit;
};
struct Outcome {
    Result result;
    std::uint64_t charged; // resulting budget on successful preflight
};

// Prepared jobs borrow immutable witness storage until the executor returns.
// The caller must join all workers before returning; never retain the spans.
struct VerificationTask {
    Digest spending;
    tx::WitnessView witness;
};
[[nodiscard]] Result verify_task(const Digest& chain, const VerificationTask& task,
    const secp256k1_context* classical, const pq::Provider* provider) noexcept;
// Deterministic reduction for signature-stage results only. Unexpected
// values and local faults defer; malformed precedes cryptographic mismatch.
[[nodiscard]] constexpr Result merge_verification(Result a, Result b) noexcept {
    const auto rank=[](Result r) {
        switch(r) {
        case Result::protected_inputs_valid: return 0;
        case Result::invalid_signature_or_key: return 1;
        case Result::malformed: return 2;
        default: return 3;
        }
    };
    const int worst=rank(a)>rank(b)?rank(a):rank(b);
    switch(worst) {
    case 0: return Result::protected_inputs_valid;
    case 1: return Result::invalid_signature_or_key;
    case 2: return Result::malformed;
    default: return Result::local_error;
    }
}
using VerificationExecutor = std::function<Result(const Digest&, std::span<const VerificationTask>)>;

// Candidate transcript only; matches D2 laboratory domain and field order.
[[nodiscard]] std::vector<std::uint8_t> transcript(const Digest& chain,
    const Digest& spending, Bytes classical_key, Bytes pq_key);

// Caller must supply complete transaction data and authenticated prevouts in
// exact input order. This isolated adapter cannot authenticate chain data,
// check monetary rules, verify legacy inputs, or decide network activation.
// "protected_inputs_valid" NEVER means the whole transaction is valid.
[[nodiscard]] Outcome check_protected_inputs(
    bool lab_active, const Digest& chain, std::uint32_t version,
    std::span<const tx::Prevout> inputs, std::span<const tx::Output> outputs,
    std::uint32_t locktime, std::span<const InputAuthorization> authorizations,
    WorkBudget budget, const secp256k1_context* classical,
    const pq::Provider* provider,
    const VerificationExecutor& executor = {}, LabEncoding encoding=LabEncoding::synthetic) noexcept;
} // namespace profundus::validation
