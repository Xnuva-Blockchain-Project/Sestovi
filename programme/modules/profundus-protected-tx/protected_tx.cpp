// SPDX-License-Identifier: MIT
#include "protected_tx.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <memory>
#include <string_view>

namespace profundus::tx {
namespace {
constexpr std::string_view KEY_DOMAIN = "XNUVA-PRF-LAB-OUTPUT-SCHNORR-MLDSA65-V1";
constexpr std::string_view TX_DOMAIN = "XNUVA-PRF-LAB-ALL-INPUTS-OUTPUTS-V1";
constexpr std::string_view INPUT_DOMAIN = "XNUVA-PRF-LAB-SPENDING-INPUT-V1";
constexpr std::array<std::size_t, 4> LENGTHS{32, 1952, 64, 3309};

class Hash {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{
        EVP_MD_CTX_new(), EVP_MD_CTX_free};
    std::size_t size = 0;
    Result status = ctx && EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) == 1
        ? Result::ok : Result::operational_error;
public:
    void add(Bytes data) noexcept {
        if (status != Result::ok) return;
        if (data.size() > MAX_PREIMAGE - size) { status = Result::malformed; return; }
        if (!data.empty() && EVP_DigestUpdate(ctx.get(), data.data(), data.size()) != 1) {
            status = Result::operational_error; return;
        }
        size += data.size();
    }
    void domain(std::string_view s) noexcept {
        add(Bytes(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()));
    }
    void number(std::uint64_t value, std::size_t width) noexcept {
        std::array<std::uint8_t, 8> bytes{};
        for (std::size_t i = 0; i < width; ++i)
            bytes[i] = static_cast<std::uint8_t>(value >> (8*i));
        add(Bytes(bytes).first(width));
    }
    void script(Bytes bytes) noexcept {
        if (bytes.size() > MAX_SCRIPT) {
            if (status == Result::ok) status = Result::malformed;
            return;
        }
        number(bytes.size(), 4);
        add(bytes);
    }
    Result finish(Digest& out) noexcept {
        if (status != Result::ok) return status;
        Digest digest{};
        unsigned int n = 0;
        if (EVP_DigestFinal_ex(ctx.get(), digest.data(), &n) != 1 || n != digest.size())
            return Result::operational_error;
        out = digest;
        return Result::ok;
    }
};

bool prefix(Bytes raw, std::size_t& pos, std::size_t n) noexcept {
    if (n < 253) {
        if (pos >= raw.size() || raw[pos] != n) return false;
        ++pos;
    } else {
        if (raw.size() - pos < 3 || raw[pos] != 0xfd ||
            raw[pos+1] != (n & 0xff) || raw[pos+2] != (n >> 8)) return false;
        pos += 3;
    }
    return true;
}
void append_prefix(std::vector<std::uint8_t>& out, std::size_t n) {
    if (n < 253) out.push_back(static_cast<std::uint8_t>(n));
    else {
        out.push_back(0xfd);
        out.push_back(static_cast<std::uint8_t>(n & 0xff));
        out.push_back(static_cast<std::uint8_t>(n >> 8));
    }
}
}
std::optional<WitnessView> parse_witness(Bytes raw) noexcept {
    if (raw.size() != WITNESS_BYTES || raw[0] != 4) return std::nullopt;
    std::array<Bytes, 4> fields{};
    std::size_t pos = 1;
    for (std::size_t i = 0; i < fields.size(); ++i) {
        if (!prefix(raw, pos, LENGTHS[i]) || LENGTHS[i] > raw.size()-pos)
            return std::nullopt;
        fields[i] = raw.subspan(pos, LENGTHS[i]);
        pos += LENGTHS[i];
    }
    if (pos != raw.size()) return std::nullopt;
    return WitnessView{fields[0], fields[1], fields[2], fields[3]};
}
std::optional<std::vector<std::uint8_t>> encode_witness(const WitnessView& w) {
    const std::array fields{w.classical_key, w.pq_key, w.classical_signature, w.pq_signature};
    for (std::size_t i = 0; i < fields.size(); ++i)
        if (fields[i].size() != LENGTHS[i]) return std::nullopt;
    std::vector<std::uint8_t> raw;
    raw.reserve(WITNESS_BYTES);
    raw.push_back(4);
    for (const auto field : fields) {
        append_prefix(raw, field.size());
        raw.insert(raw.end(), field.begin(), field.end());
    }
    return raw;
}
Result key_commitment(Bytes classical, Bytes pq, Digest& out) noexcept {
    if (classical.size() != LENGTHS[0] || pq.size() != LENGTHS[1]) return Result::malformed;
    Hash h;
    h.domain(KEY_DOMAIN);
    h.add(classical);
    h.add(pq);
    return h.finish(out);
}
Result matches_output(Bytes program, Bytes raw) noexcept {
    if (program.size() != 32) return Result::malformed;
    const auto w = parse_witness(raw);
    if (!w) return Result::malformed;
    Digest digest{};
    const auto result = key_commitment(w->classical_key, w->pq_key, digest);
    if (result != Result::ok) return result;
    return std::equal(program.begin(), program.end(), digest.begin())
        ? Result::ok : Result::mismatch;
}
Result transaction_commitment(const Digest& chain, std::uint32_t version,
    std::span<const Prevout> inputs, std::span<const Output> outputs,
    std::uint32_t locktime, Digest& out) noexcept {
    if (inputs.empty() || inputs.size() > MAX_RECORDS ||
        outputs.empty() || outputs.size() > MAX_RECORDS) return Result::malformed;
    Hash h;
    h.domain(TX_DOMAIN);
    h.add(chain);
    h.number(version, 4);
    h.number(inputs.size(), 4);
    for (const auto& in : inputs) {
        h.add(in.txid);
        h.number(in.index, 4);
        h.number(in.amount, 8);
        h.script(in.script);
        h.number(in.sequence, 4);
    }
    h.number(outputs.size(), 4);
    for (const auto& output : outputs) {
        h.number(output.amount, 8);
        h.script(output.script);
    }
    h.number(locktime, 4);
    return h.finish(out);
}
Result spending_commitment(const Digest& transaction, std::uint32_t index,
    std::uint32_t input_count, Digest& out) noexcept {
    if (input_count > MAX_RECORDS || index >= input_count) return Result::malformed;
    Hash h;
    h.domain(INPUT_DOMAIN);
    h.add(transaction);
    h.number(input_count, 4);
    h.number(index, 4);
    return h.finish(out);
}
std::optional<std::uint64_t> charge(std::uint64_t used, std::uint64_t count,
    std::uint64_t cost, std::uint64_t limit) noexcept {
    if (!cost || used > limit || count > (limit-used)/cost) return std::nullopt;
    return used + count*cost;
}
} // namespace profundus::tx
