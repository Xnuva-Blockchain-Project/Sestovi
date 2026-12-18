// SPDX-License-Identifier: MIT
#pragma once
#include <wallet/db.h>
#include <wallet_keys.hpp>
#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <uint256.h>

class CCoinsViewCache;
class ChainstateManager;
namespace wallet { class CWallet; }
#include <ios>
#include <set>
#include <utility>

namespace profundus::wallet_lab {
// Disposable database adapter only. Never attach to a CWallet or a real
// wallet.dat. This record is deliberately outside production wallet loading,
// feature flags, address generation and migration. No KDF or key source
// is selected here; the caller supplies a dedicated authenticated key.
using RecordKey = std::pair<std::string,std::pair<tx::Digest,tx::Digest>>;
[[nodiscard]] RecordKey Key(const tx::Digest& chain,const tx::Digest& commitment);
struct Record {
    std::uint32_t version{1};
    wallet::Envelope encrypted{};
    template<typename Stream> void Serialize(Stream& s) const {
        s << version << encrypted;
    }
    template<typename Stream> void Unserialize(Stream& s) {
        s >> version >> encrypted;
        if(version!=1 || !s.empty()) throw std::ios_base::failure("invalid lab envelope record");
    }
};
// Caller owns the transaction, rollback on false, and database isolation.
// Verify ownership before writing; never overwrite or commit here.
[[nodiscard]] bool Store(::wallet::DatabaseBatch& batch,const tx::Digest& chain,
    const tx::Digest& commitment,tx::Bytes wrapping_key,const wallet::Envelope& encrypted) noexcept;
// Structural read only; callers must not infer ownership from existence.
[[nodiscard]] std::optional<Record> ReadEncrypted(::wallet::DatabaseBatch& batch,
    const tx::Digest& chain,const tx::Digest& commitment) noexcept;
[[nodiscard]] std::optional<wallet::PublicPair> Recover(::wallet::DatabaseBatch& batch,
    const tx::Digest& chain,const tx::Digest& commitment,tx::Bytes wrapping_key) noexcept;
// No retained unlock state; an empty/mismatched key fails closed.
// Signing a candidate digest is not approval, funding or broadcasting.
[[nodiscard]] std::optional<std::vector<std::uint8_t>> Sign(::wallet::DatabaseBatch& batch,
    const tx::Digest& chain,const tx::Digest& commitment,const tx::Digest& spending,
    tx::Bytes wrapping_key) noexcept;

// Laboratory approval snapshot, not a wallet unlock or authenticated user
// approval token. The caller must hold the relevant view/wallet locks and
// explicitly approve the preview and fee cap. No production key custody.
// Initial scope: all inputs belong to the same protected record; no
// coinbase, partial signing, legacy inputs, PSBT, or broadcasting.
struct SpendPreview {
    tx::Digest chain,commitment,transaction_digest;
    uint256 tip;
    int spend_height;
    CAmount fee;
    validation::LabEncoding encoding;
    bool operator==(const SpendPreview&) const = default;
};
[[nodiscard]] std::optional<SpendPreview> PreviewSpend(
    const CTransaction& unsigned_tx,const CCoinsViewCache& coins,
    const uint256& genesis,int spend_height,const tx::Digest& commitment,
    validation::LabEncoding encoding) noexcept;
// Recompute from the current authenticated view. Never return a partially
// signed transaction; keep the caller's unsigned transaction unchanged.
// Approval covers all inputs/outputs, amounts, scripts, sequences, locktime,
// version, chain and tip. Native script/locktime policy and activation still
// require independent validation; this is not a production spend API.
[[nodiscard]] std::optional<CMutableTransaction> SignApprovedSpend(
    ::wallet::DatabaseBatch& batch,const CTransaction& unsigned_tx,
    const CCoinsViewCache& coins,const uint256& genesis,int spend_height,
    const SpendPreview& approved,CAmount max_fee,tx::Bytes wrapping_key) noexcept;
}

namespace profundus::wallet_native {
// Single atomic record in the native encrypted wallet database. No
// plaintext private keys, independent sidecar, or automatic address issuance.
inline constexpr const char* RECORD_TYPE = "profundus-native-key-v1";
struct CustodyRecord {
    std::uint32_t version{1};
    std::array<unsigned char,48> wrapped_key{};
    wallet::Envelope envelope{};
    template<typename Stream> void Serialize(Stream& s) const {
        s << version << wrapped_key << envelope;
    }
    template<typename Stream> void Unserialize(Stream& s) {
        s >> version >> wrapped_key >> envelope;
        if(version != 1 || !s.empty()) throw std::ios_base::failure("invalid native protected key record");
    }
};
[[nodiscard]] bool CheckCustodyRecords(::wallet::DatabaseBatch& batch, bool expected,
    const uint256* genesis=nullptr, std::set<CScript>* scripts=nullptr) noexcept;
// Internal custody primitives only. No funding, address publication or
// automatic migration before native ownership and recovery qualification.
[[nodiscard]] std::optional<wallet::PublicPair> CreateCustodyRecord(
    ChainstateManager& manager, ::wallet::CWallet& owner) noexcept;
[[nodiscard]] std::optional<wallet::PublicPair> RecoverCustodyRecord(
    ChainstateManager& manager, ::wallet::CWallet& owner, const tx::Digest& commitment) noexcept;
// Internal explicit-approval signing path; no automatic coin selection or broadcast.
[[nodiscard]] std::optional<wallet_lab::SpendPreview> PreviewProtectedSpend(
    ChainstateManager& manager, ::wallet::CWallet& owner,
    const CTransaction& unsigned_tx, const tx::Digest& commitment) noexcept;
[[nodiscard]] std::optional<CMutableTransaction> SignProtectedSpend(
    ChainstateManager& manager, ::wallet::CWallet& owner, const CTransaction& unsigned_tx,
    const wallet_lab::SpendPreview& approved, CAmount max_fee) noexcept;
}
