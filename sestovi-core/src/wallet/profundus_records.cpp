// SPDX-License-Identifier: MIT
#include <wallet/profundus_records.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/crypter.h>
#include <crypto/hmac_sha256.h>
#include <kernel/chainparams.h>
#include <validation.h>
#include <random.h>
#include <util/time.h>
#include <txmempool.h>
#include <script/interpreter.h>
#include <set>
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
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

std::optional<SpendPreview> PreviewSpend(
    const CTransaction& transaction,const CCoinsViewCache& coins,
    const uint256& genesis,int spend_height,const tx::Digest& commitment,
    validation::LabEncoding encoding) noexcept {
    try {
        if(genesis.IsNull() || spend_height<=0 || !validation::known_encoding(encoding) ||
           transaction.IsCoinBase() || transaction.IsCoinStake() || transaction.vin.empty() || transaction.vout.empty() ||
           transaction.vin.size()>tx::MAX_RECORDS || transaction.vout.size()>tx::MAX_RECORDS ||
           (encoding == validation::LabEncoding::regtest_v2 && HopiumHasTxTime(transaction.version)))
            return std::nullopt;
        const auto tip=coins.GetBestBlock();
        if(tip.IsNull()) return std::nullopt;
        // Reuse native duplicate-input, output-range and fee checks.
        TxValidationState state;
        if(!CheckTransaction(transaction,state)) return std::nullopt;
        std::vector<CTxOut> previous;
        previous.reserve(transaction.vin.size());
        for(const auto& input:transaction.vin) {
            if(!input.scriptSig.empty() || !input.scriptWitness.IsNull()) return std::nullopt;
            const auto coin=coins.GetCoin(input.prevout);
            if(!coin || coin->IsSpent() || coin->IsRewardOutput() ||
               coin->nHeight>=static_cast<unsigned>(spend_height) ||
               !MoneyRange(coin->out.nValue)) return std::nullopt;
            const auto& script=coin->out.scriptPubKey;
            if(!validation::protected_script({script.data(),script.size()},encoding) ||
               !std::equal(commitment.begin(),commitment.end(),script.begin()+2))
                return std::nullopt;
            previous.push_back(coin->out);
        }
        CAmount fee{};
        if(!Consensus::CheckTxInputs(transaction,state,coins,spend_height,fee)) return std::nullopt;
        std::vector<tx::Prevout> inputs;
        std::vector<tx::Output> outputs;
        inputs.reserve(transaction.vin.size());
        outputs.reserve(transaction.vout.size());
        for(std::size_t i=0;i<transaction.vin.size();++i) {
            const auto& in=transaction.vin[i];
            const auto& coin=previous[i];
            tx::Digest raw{};
            const auto hash=in.prevout.hash.ToUint256();
            std::copy(hash.begin(),hash.end(),raw.begin());
            inputs.push_back({raw,in.prevout.n,static_cast<std::uint64_t>(coin.nValue),
                {coin.scriptPubKey.data(),coin.scriptPubKey.size()},in.nSequence});
        }
        for(const auto& out:transaction.vout)
            outputs.push_back({static_cast<std::uint64_t>(out.nValue),
                {out.scriptPubKey.data(),out.scriptPubKey.size()}});
        tx::Digest chain{},digest{};
        std::copy(genesis.begin(),genesis.end(),chain.begin());
        if(tx::transaction_commitment(chain,transaction.version,inputs,outputs,
            transaction.nLockTime,digest)!=tx::Result::ok || coins.GetBestBlock()!=tip)
            return std::nullopt;
        return SpendPreview{chain,commitment,digest,tip,spend_height,fee,encoding};
    } catch(...) { return std::nullopt; }
}
static std::optional<CMutableTransaction> SignEnvelopeSpend(
    const wallet::Envelope& envelope,const CTransaction& unsigned_tx,
    const CCoinsViewCache& coins,const uint256& genesis,int spend_height,
    const SpendPreview& approved,CAmount max_fee,tx::Bytes wrapping_key) noexcept {
    try {
        if(!MoneyRange(max_fee) || wrapping_key.size()!=32) return std::nullopt;
        const auto current=PreviewSpend(unsigned_tx,coins,genesis,spend_height,
            approved.commitment,approved.encoding);
        if(!current || *current!=approved || current->fee>max_fee) return std::nullopt;
        if(!wallet::recover_public(current->chain,current->commitment,wrapping_key,envelope))
            return std::nullopt;
        CMutableTransaction staged(unsigned_tx);
        for(std::uint32_t i=0;i<staged.vin.size();++i) {
            tx::Digest bound{};
            if(tx::spending_commitment(current->transaction_digest,i,
                static_cast<std::uint32_t>(staged.vin.size()),bound)!=tx::Result::ok)
                return std::nullopt;
            const auto witness=wallet::sign_candidate(current->chain,current->commitment,
                bound,wrapping_key,envelope);
            if(!witness) return std::nullopt;
            const auto fields=tx::parse_witness(*witness);
            if(!fields) return std::nullopt;
            for(const auto field:{fields->classical_key,fields->pq_key,
                                  fields->classical_signature,fields->pq_signature})
                staged.vin[i].scriptWitness.stack.emplace_back(field.begin(),field.end());
        }
        // The caller holds the relevant locks; also reject observed drift
        // before releasing the complete candidate transaction.
        const auto after=PreviewSpend(unsigned_tx,coins,genesis,spend_height,
            approved.commitment,approved.encoding);
        if(!after || *after!=approved) return std::nullopt;
        return staged;
    } catch(...) { return std::nullopt; }
}

// Preserve the isolated fixture API while sharing the actual signing path.
std::optional<CMutableTransaction> SignApprovedSpend(
    ::wallet::DatabaseBatch& batch,const CTransaction& unsigned_tx,
    const CCoinsViewCache& coins,const uint256& genesis,int spend_height,
    const SpendPreview& approved,CAmount max_fee,tx::Bytes wrapping_key) noexcept {
    const auto record=ReadEncrypted(batch,approved.chain,approved.commitment);
    if(!record) return std::nullopt;
    return SignEnvelopeSpend(record->encrypted,unsigned_tx,coins,genesis,
        spend_height,approved,max_fee,wrapping_key);
}


namespace {
std::optional<SpendPreview> CurrentPreview(ChainstateManager& manager,::wallet::CWallet& owner,
    const CTransaction& tx,const tx::Digest& commitment) {
    AssertLockHeld(cs_main);
    AssertLockHeld(owner.cs_wallet);
    auto& cs=manager.ActiveChainstate();
    auto* tip=cs.m_chain.Tip();
    auto* pool=cs.GetMempool();
    if(!tip || !pool || !CheckFinalTxAtTip(*tip,tx)) return std::nullopt;
    {
        LOCK(pool->cs);
        for(const auto& input:tx.vin)
            if(owner.IsLockedCoin(input.prevout) || pool->GetConflictTx(input.prevout))
                return std::nullopt;
    }
    auto preview=PreviewSpend(tx,cs.CoinsTip(),manager.GetConsensus().hashGenesisBlock,
        tip->nHeight+1,commitment,validation::LabEncoding::regtest_v2);
    if(!preview) return std::nullopt;
    const auto points=CalculateLockPointsAtTip(tip,cs.CoinsTip(),tx);
    if(!points || !CheckSequenceLocksAtTip(tip,*points)) return std::nullopt;
    return preview;
}
}
}

namespace profundus::wallet_native {
namespace {
using KeyType=std::pair<std::string,std::pair<tx::Digest,tx::Digest>>;
KeyType Key(const tx::Digest& chain,const tx::Digest& commitment) {
    return {RECORD_TYPE,{chain,commitment}};
}
tx::Digest Chain(const ChainstateManager& manager) {
    tx::Digest chain{};
    const auto& genesis=manager.GetConsensus().hashGenesisBlock;
    std::copy(genesis.begin(),genesis.end(),chain.begin());
    return chain;
}
::wallet::CKeyingMaterial WrappingKey(const ::wallet::CKeyingMaterial& master,
    const tx::Digest& chain,const tx::Digest& commitment) {
    static constexpr unsigned char domain[]="XNUVA-PROFUNDUS-NATIVE-OUTER-WRAP-V1";
    ::wallet::CKeyingMaterial result(32);
    CHMAC_SHA256(master.data(),master.size()).Write(domain,sizeof(domain)-1)
        .Write(chain.data(),chain.size()).Write(commitment.data(),commitment.size()).Finalize(result.data());
    return result;
}
uint256 IV(const tx::Digest& commitment) {
    uint256 value;
    std::copy(commitment.begin(),commitment.end(),value.begin());
    return value;
}
bool Eligible(const ::wallet::CWallet& owner) {
    return owner.HaveChain() && owner.IsWalletFlagSet(::wallet::WALLET_FLAG_DESCRIPTORS) && owner.GetDatabase().Format()=="sqlite" &&
        owner.HasEncryptionKeys() && owner.HaveCryptedKeys() && !owner.IsLocked() &&
        !owner.IsWalletFlagSet(::wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
        !owner.IsWalletFlagSet(::wallet::WALLET_FLAG_EXTERNAL_SIGNER);
}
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
std::optional<wallet::PublicPair> CreateCustodyRecord(
    ChainstateManager& manager,::wallet::CWallet& owner) noexcept {
    try {
        LOCK2(cs_main,owner.cs_wallet);
        auto* tip=manager.ActiveChainstate().m_chain.Tip();
        if(!tip || manager.m_blockman.LoadingBlocks() || tip != manager.m_best_header ||
           !tip->IsValid(BLOCK_VALID_SCRIPTS) || tip->GetBlockTime() < GetTime() - 2 * 60 * 60 ||
           manager.IsInitialBlockDownload() || !manager.GetConsensus().QuantumShieldActiveAt(tip->nHeight) ||
           !Eligible(owner) || owner.GetLastBlockHash()!=tip->GetBlockHash()) return std::nullopt;
        const auto chain=Chain(manager);
        std::optional<wallet::PublicPair> result;
        const bool ok=owner.WithEncryptionKey([&](const ::wallet::CKeyingMaterial& master) {
            if(master.size()!=32) return false;
            ::wallet::CKeyingMaterial wrap(32);
            GetStrongRandBytes(wrap);
            const auto created=wallet::generate(chain,wrap);
            if(!created) return false;
            const auto& commitment=created->public_pair.commitment;
            auto key=WrappingKey(master,chain,commitment);
            std::vector<unsigned char> cipher;
            if(!::wallet::EncryptSecret(key,wrap,IV(commitment),cipher) || cipher.size()!=48 ||
               !wallet::recover_public(chain,commitment,wrap,created->encrypted)) return false;
            CustodyRecord record;
            std::copy(cipher.begin(),cipher.end(),record.wrapped_key.begin());
            record.envelope=created->encrypted;
            auto batch=owner.GetDatabase().MakeBatch();
            const uint64_t flags=owner.GetWalletFlags() | ::wallet::WALLET_FLAG_QUANTUMSHIELD;
            if(!batch->TxnBegin()) return false;
            if(!batch->Write(Key(chain,commitment),record,false) ||
               !batch->Write(::wallet::DBKeys::FLAGS,flags) || !batch->TxnCommit()) {
                if(batch->HasActiveTxn()) batch->TxnAbort();
                return false;
            }
            if(!owner.LoadWalletFlags(flags)) return false;
            CScript script;
            script << OP_2 << std::vector<unsigned char>(commitment.begin(),commitment.end());
            owner.RegisterQuantumShieldScript(script);
            result=created->public_pair;
            return true;
        });
        return ok?result:std::nullopt;
    } catch(...) { return std::nullopt; }
}
std::optional<wallet::PublicPair> RecoverCustodyRecord(
    ChainstateManager& manager,::wallet::CWallet& owner,const tx::Digest& commitment) noexcept {
    try {
        LOCK2(cs_main,owner.cs_wallet);
        if(!Eligible(owner) || !owner.IsWalletFlagSet(::wallet::WALLET_FLAG_QUANTUMSHIELD)) return std::nullopt;
        const auto chain=Chain(manager);
        std::optional<wallet::PublicPair> result;
        const bool ok=owner.WithEncryptionKey([&](const ::wallet::CKeyingMaterial& master) {
            if(master.size()!=32) return false;
            auto batch=owner.GetDatabase().MakeBatch();
            CustodyRecord record;
            if(!batch->Read(Key(chain,commitment),record)) return false;
            auto key=WrappingKey(master,chain,commitment);
            ::wallet::CKeyingMaterial wrap;
            if(!::wallet::DecryptSecret(key,record.wrapped_key,IV(commitment),wrap) || wrap.size()!=32) return false;
            result=wallet::recover_public(chain,commitment,wrap,record.envelope);
            return result.has_value();
        });
        return ok?result:std::nullopt;
    } catch(...) { return std::nullopt; }
}
namespace {
bool ActiveWallet(ChainstateManager& manager,const ::wallet::CWallet& owner) {
    const auto* tip=manager.ActiveChainstate().m_chain.Tip();
    return tip && !manager.m_blockman.LoadingBlocks() && tip == manager.m_best_header &&
        tip->IsValid(BLOCK_VALID_SCRIPTS) && tip->GetBlockTime() >= GetTime() - 2 * 60 * 60 &&
        !manager.IsInitialBlockDownload() &&
        manager.GetConsensus().QuantumShieldActiveAt(tip->nHeight) &&
        Eligible(owner) && owner.GetLastBlockHash()==tip->GetBlockHash();
}
}
std::optional<wallet_lab::SpendPreview> PreviewProtectedSpend(
    ChainstateManager& manager,::wallet::CWallet& owner,
    const CTransaction& unsigned_tx,const tx::Digest& commitment) noexcept {
    try {
        LOCK2(cs_main,owner.cs_wallet);
        if(!ActiveWallet(manager,owner) ||
           unsigned_tx.vin.size()>Consensus::Params::QUANTUMSHIELD_PROTECTED_INPUT_LIMIT ||
           !RecoverCustodyRecord(manager,owner,commitment)) return std::nullopt;
        return wallet_lab::CurrentPreview(manager,owner,unsigned_tx,commitment);
    } catch(...) { return std::nullopt; }
}
std::optional<CMutableTransaction> SignProtectedSpend(
    ChainstateManager& manager,::wallet::CWallet& owner,const CTransaction& unsigned_tx,
    const wallet_lab::SpendPreview& approved,CAmount max_fee) noexcept {
    try {
        LOCK2(cs_main,owner.cs_wallet);
        const auto preview=PreviewProtectedSpend(manager,owner,unsigned_tx,approved.commitment);
        if(!preview || *preview!=approved || !MoneyRange(max_fee) || preview->fee>max_fee)
            return std::nullopt;
        const auto chain=Chain(manager);
        std::optional<CMutableTransaction> result;
        const bool ok=owner.WithEncryptionKey([&](const ::wallet::CKeyingMaterial& master) {
            if(master.size()!=32) return false;
            auto batch=owner.GetDatabase().MakeBatch();
            CustodyRecord record;
            if(!batch->Read(Key(chain,approved.commitment),record)) return false;
            auto key=WrappingKey(master,chain,approved.commitment);
            ::wallet::CKeyingMaterial wrap;
            if(!::wallet::DecryptSecret(key,record.wrapped_key,IV(approved.commitment),wrap) ||
               wrap.size()!=32) return false;
            result=wallet_lab::SignEnvelopeSpend(record.envelope,unsigned_tx,
                manager.ActiveChainstate().CoinsTip(),manager.GetConsensus().hashGenesisBlock,
                approved.spend_height,approved,max_fee,wrap);
            return result.has_value();
        });
        return ok?result:std::nullopt;
    } catch(...) { return std::nullopt; }
}
}
