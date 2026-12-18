// SPDX-License-Identifier: MIT
// Database-only Shield record operations; usable by the standalone wallet tool.
#include <wallet/profundus_records.h>
#include <algorithm>

namespace profundus::wallet_lab {
RecordKey Key(const tx::Digest& chain,const tx::Digest& commitment) {
    return {"profundus-lab-envelope-v1",{chain,commitment}};
}
bool Store(::wallet::DatabaseBatch& batch,const tx::Digest& chain,
    const tx::Digest& commitment,tx::Bytes wrapping_key,const wallet::Envelope& encrypted) noexcept {
    try {
        if(!batch.HasActiveTxn() ||
           !wallet::recover_public(chain,commitment,wrapping_key,encrypted)) return false;
        return batch.Write(Key(chain,commitment),Record{1,encrypted},false);
    } catch(...) { return false; }
}
std::optional<Record> ReadEncrypted(::wallet::DatabaseBatch& batch,
    const tx::Digest& chain,const tx::Digest& commitment) noexcept {
    try {
        Record record;
        if(!batch.Read(Key(chain,commitment),record)) return std::nullopt;
        return record;
    } catch(...) { return std::nullopt; }
}
std::optional<wallet::PublicPair> Recover(::wallet::DatabaseBatch& batch,
    const tx::Digest& chain,const tx::Digest& commitment,tx::Bytes wrapping_key) noexcept {
    const auto record=ReadEncrypted(batch,chain,commitment);
    if(!record) return std::nullopt;
    return wallet::recover_public(chain,commitment,wrapping_key,record->encrypted);
}
std::optional<std::vector<std::uint8_t>> Sign(::wallet::DatabaseBatch& batch,
    const tx::Digest& chain,const tx::Digest& commitment,const tx::Digest& spending,
    tx::Bytes wrapping_key) noexcept {
    const auto record=ReadEncrypted(batch,chain,commitment);
    if(!record) return std::nullopt;
    return wallet::sign_candidate(chain,commitment,spending,wrapping_key,record->encrypted);
}
}

namespace profundus::wallet_native {
namespace {
using KeyType=std::pair<std::string,std::pair<tx::Digest,tx::Digest>>;
}
bool CheckCustodyRecords(::wallet::DatabaseBatch& batch,bool expected,
    const uint256* genesis,std::set<CScript>* scripts) noexcept {
    try {
        DataStream prefix;
        prefix << std::string(RECORD_TYPE);
        auto cursor=batch.GetNewPrefixCursor(prefix);
        if(!cursor) return false;
        bool found=false;
        for(;;) {
            DataStream key,value;
            const auto status=cursor->Next(key,value);
            if(status==::wallet::DatabaseCursor::Status::DONE) return found==expected;
            if(status!=::wallet::DatabaseCursor::Status::MORE || !expected) return false;
            KeyType identity;
            CustodyRecord record;
            key >> identity;
            value >> record;
            if(!key.empty() || identity.first!=RECORD_TYPE) return false;
            // The shared envelope binds these public identifiers in its authenticated header.
            if(!std::equal(identity.second.first.begin(),identity.second.first.end(),record.envelope.begin()+4) ||
               !std::equal(identity.second.second.begin(),identity.second.second.end(),record.envelope.begin()+36))
                return false;
            if(genesis && !std::equal(identity.second.first.begin(),identity.second.first.end(),genesis->begin()))
                return false;
            if(scripts) {
                CScript script;
                script << OP_2 << std::vector<unsigned char>(identity.second.second.begin(),identity.second.second.end());
                if(!scripts->insert(script).second) return false;
            }
            found=true;
        }
    } catch(...) { return false; }
}
}
