// SPDX-License-Identifier: MIT
#include "validation.hpp"
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <stdexcept>
#include <string_view>

namespace profundus::validation {
namespace {
Result map_tx(tx::Result result) noexcept {
    switch (result) {
    case tx::Result::ok: return Result::protected_inputs_valid;
    case tx::Result::malformed: return Result::malformed;
    case tx::Result::mismatch: return Result::invalid_signature_or_key;
    case tx::Result::operational_error: return Result::local_error;
    }
    return Result::local_error;
}
}
std::vector<std::uint8_t> transcript(const Digest& chain,
    const Digest& spending, Bytes classical_key, Bytes pq_key) {
    if (classical_key.size() != 32 || pq_key.size() != pq::PUBLIC_KEY_BYTES)
        throw std::invalid_argument("key length");
    constexpr std::string_view domain = "XNUVA-PRF-LAB-SCHNORR-MLDSA65-V1";
    std::vector<std::uint8_t> out;
    out.reserve(domain.size()+64+32+pq::PUBLIC_KEY_BYTES);
    out.insert(out.end(), domain.begin(), domain.end());
    out.insert(out.end(), chain.begin(), chain.end());
    out.insert(out.end(), spending.begin(), spending.end());
    out.insert(out.end(), classical_key.begin(), classical_key.end());
    out.insert(out.end(), pq_key.begin(), pq_key.end());
    return out;
}
Result verify_task(const Digest& chain, const VerificationTask& task,
    const secp256k1_context* classical, const pq::Provider* provider) noexcept {
    const auto& w=task.witness;
    if (w.classical_key.size()!=32 || w.classical_signature.size()!=64 ||
        w.pq_key.size()!=pq::PUBLIC_KEY_BYTES || w.pq_signature.size()!=pq::SIGNATURE_BYTES)
        return Result::malformed;
    if (!classical || !provider || !provider->ready()) return Result::local_error;
    try {
        const auto msg=transcript(chain,task.spending,w.classical_key,w.pq_key);
        secp256k1_xonly_pubkey key;
        if (!secp256k1_xonly_pubkey_parse(classical,&key,w.classical_key.data()) ||
            !secp256k1_schnorrsig_verify(classical,w.classical_signature.data(),
                msg.data(),msg.size(),&key)) return Result::invalid_signature_or_key;
        switch(provider->verify(w.pq_key,msg,w.pq_signature)) {
        case pq::Result::valid: return Result::protected_inputs_valid;
        case pq::Result::invalid: return Result::invalid_signature_or_key;
        case pq::Result::malformed: return Result::malformed;
        default: return Result::local_error;
        }
    } catch (...) { return Result::local_error; }
}
Outcome check_protected_inputs(bool active, const Digest& chain,
    std::uint32_t version, std::span<const tx::Prevout> inputs,
    std::span<const tx::Output> outputs, std::uint32_t locktime,
    std::span<const InputAuthorization> authorizations, WorkBudget budget,
    const secp256k1_context* classical, const pq::Provider* provider,
    const VerificationExecutor& executor, LabEncoding encoding) noexcept {
    auto used = budget.used;
    auto fail = [&](Result r) { return Outcome{r, used}; };
    if (inputs.empty() || outputs.empty() || inputs.size() != authorizations.size())
        return fail(Result::malformed);
    if (!known_encoding(encoding) || !budget.cost_per_protected_input || budget.used > budget.limit)
        return fail(Result::local_error);
    std::uint64_t count = 0;
    for (const auto& input : inputs) if (protected_script(input.script,encoding)) ++count;
    if (!count) return fail(Result::no_protected_inputs);
    if (!active) return fail(Result::inactive);
    if (inputs.size()>tx::MAX_RECORDS || outputs.size()>tx::MAX_RECORDS)
        return fail(Result::malformed);
    const auto charged = tx::charge(used, count, budget.cost_per_protected_input, budget.limit);
    if (!charged) return fail(Result::over_budget);
    used = *charged;
    try {
        // Authenticate all protected key commitments and structural bounds
        // before expensive signature verification. No caller-supplied program.
        for (std::size_t i = 0; i < inputs.size(); ++i) {
            if (!protected_script(inputs[i].script,encoding)) continue;
            if (!authorizations[i].empty_script_sig) return fail(Result::malformed);
            const auto match = tx::matches_output(inputs[i].script.subspan(2),
                                                  authorizations[i].witness);
            if (match != tx::Result::ok) return fail(map_tx(match));
        }
        if (!executor && (!classical || !provider || !provider->ready())) return fail(Result::local_error);
        Digest digest{};
        const auto hashed = tx::transaction_commitment(chain, version, inputs, outputs,
                                                       locktime, digest);
        if (hashed != tx::Result::ok) return fail(map_tx(hashed));
        // Precompute once; no O(n^2) transaction rehash per input.
        std::vector<VerificationTask> tasks;
        tasks.reserve(static_cast<std::size_t>(count));
        for (std::size_t i = 0; i < inputs.size(); ++i) {
            if (!protected_script(inputs[i].script,encoding)) continue;
            const auto w = tx::parse_witness(authorizations[i].witness);
            if (!w) return fail(Result::malformed);
            Digest spending{};
            const auto bound = tx::spending_commitment(digest,
                static_cast<std::uint32_t>(i), static_cast<std::uint32_t>(inputs.size()), spending);
            if (bound != tx::Result::ok) return fail(map_tx(bound));
            tasks.push_back({spending,*w});
        }
        // The same prepared tasks and verification routine serve both paths.
        // A local failure in any completed job must not become peer-invalid.
        auto result=Result::protected_inputs_valid;
        if (executor) {
            result=merge_verification(result,executor(chain,tasks));
        } else {
            for (const auto& task:tasks)
                result=merge_verification(result,verify_task(chain,task,classical,provider));
        }
        return fail(result);
    } catch (...) {
        return fail(Result::local_error);
    }
}
} // namespace profundus::validation
