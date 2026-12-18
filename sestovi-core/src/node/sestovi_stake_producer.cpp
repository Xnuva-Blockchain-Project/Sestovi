// SPDX-License-Identifier: MIT
#include <node/sestovi_stake_producer.h>
#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <addresstype.h>
#include <chain_identity_security.h>
#include <validation.h>
#include <util/signalinterrupt.h>
#include <util/time.h>
#include <kernel/chainparams.h>
#include <consensus/asveru_block_signature.h>
#include <consensus/asveru_hybrid_target.h>
#include <consensus/merkle.h>
#include <consensus/sestovi_stake_producer.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <limits>

namespace sestovi::producer {
std::optional<CBlock> BuildSignedStakeCandidate(
    const CBlockIndex& parent, const CCoinsViewCache& view,
    const Consensus::Params& params, int32_t block_version, uint32_t time,
    const COutPoint& kernel, const CPubKey& pubkey,
    const asveru::consensus::StakeOriginReader& origin,
    const InputSigner& sign_input, const BlockSigner& sign_block,
    const WitnessCommitmentBuilder& witness_commitment)
{
    AssertLockHeld(::cs_main);
    if (parent.nHeight < 0 || parent.nHeight == std::numeric_limits<int>::max() ||
        !(parent.nStatus & BLOCK_ASVERU_MODIFIER_KNOWN) ||
        view.GetBestBlock() != parent.GetBlockHash() || !origin ||
        !sign_input || !sign_block || !pubkey.IsFullyValid() ||
        int64_t{time} <= parent.GetSestoviPastTimeLimit() ||
        time <= params.asveru_protocol_v3_time ||
        (time & params.asveru_stake_timestamp_mask) != 0) return {};
    const int height = parent.nHeight + 1;
    const auto bits = asveru::consensus::next_hybrid_target(
        &parent, asveru::consensus::ProofKind::stake,
        asveru::consensus::native_policy(params), asveru::consensus::indexed_proof);
    if (!bits || !*bits) return {};
    const Coin& principal = view.AccessCoin(kernel);
    if (principal.IsSpent()) return {};
    // Only legacy P2PK/P2PKH keys that can sign the block are eligible here.
    if (principal.out.scriptPubKey != GetScriptForRawPubKey(pubkey) &&
        principal.out.scriptPubKey != GetScriptForDestination(PKHash{pubkey})) return {};
    auto stake = BuildUnsignedStakeReward(height, params.asveru_last_pow_height,
        params.asveru_stake_maturity, time, kernel, principal, pubkey, 0);
    if (!stake) return {};
    const CMutableTransaction expected = *stake;
    if (!sign_input(*stake)) return {};
    // Signing must not alter the kernel, reward, timestamp or other fields.
    if (stake->vin.size() != 1 || stake->vin[0].prevout != kernel ||
        stake->vin[0].nSequence != expected.vin[0].nSequence ||
        !stake->vin[0].scriptWitness.IsNull() || stake->vout != expected.vout ||
        stake->version != expected.version || stake->nTime != expected.nTime ||
        stake->nLockTime != expected.nLockTime) return {};
    CMutableTransaction coinbase;
    coinbase.version = 1;
    coinbase.nTime = time;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vin[0].scriptSig = CScript() << height << OP_0;
    coinbase.vout.emplace_back(0, CScript{});
    CBlock block;
    block.nVersion = block_version;
    block.hashPrevBlock = parent.GetBlockHash();
    block.nTime = time;
    block.nBits = *bits;
    block.nNonce = 0;
    block.vtx.push_back(MakeTransactionRef(std::move(coinbase)));
    block.vtx.push_back(MakeTransactionRef(std::move(*stake)));
    // Commit witness before signing the block. Historical coinbase remains unchanged.
    if (params.QuantumShieldActiveAt(height)) {
        if (!witness_commitment) return {};
        witness_commitment(block);
    }
    TxValidationState cb_state, stake_state;
    if (!CheckTransaction(*block.vtx[0], cb_state) ||
        !CheckTransaction(*block.vtx[1], stake_state)) return {};
    block.hashMerkleRoot = BlockMerkleRoot(block);
    if (!sign_block(block.GetHash(), block.vchBlockSig) ||
        !asveru::consensus::check_block_signature(block)) return {};
    const auto result = asveru::consensus::check_native_stake(
        block, &parent, view, parent.asveru_stake_modifier, bits,
        {params.asveru_stake_maturity, params.asveru_protocol_v2_time,
         params.asveru_stake_timestamp_mask}, origin);
    if (result != xnuva::pos::StakeResult::accepted) return {};
    // This is not full ConnectBlock acceptance. A future caller must use the
    // existing full validation and parent recheck before any submission.
    return block;
}
bool IsLocalQualificationStakeRegtest(const ChainstateManager& manager)
{
#if SESTOVI_LOCAL_QUALIFICATION_ONLY
    return manager.GetParams().GetChainType() == ChainType::REGTEST &&
        manager.GetConsensus().hashGenesisBlock ==
            uint256{"00000197072768a59596da0ad6579421bc820ad3a2a8056647705812f3bb4fb0"};
#else
    (void)manager;
    return false;
#endif
}

bool StakeSubmissionPolicyEnabled(const ChainstateManager& manager, bool mainnet_opted_in)
{
    return IsLocalQualificationStakeRegtest(manager) ||
        (mainnet_opted_in && manager.GetParams().GetChainType() == ChainType::MAIN &&
         aurzola::security::MAINNET_CHAIN_IDENTITY_POLICY.production_block_creation_enabled);
}

bool StakeSubmissionPolicyReady(const ChainstateManager& manager,
    const CBlockIndex* tip, bool initial_download, bool transport_ready, bool mainnet_opted_in)
{
    AssertLockHeld(::cs_main);
    if (IsLocalQualificationStakeRegtest(manager)) {
        if (!tip || initial_download || !transport_ready) return false;
        const auto* genesis = tip->GetAncestor(0);
        return genesis && genesis->phashBlock &&
            genesis->GetBlockHash() == manager.GetConsensus().hashGenesisBlock;
    }
    return mainnet_opted_in && manager.GetParams().GetChainType() == ChainType::MAIN &&
        aurzola::security::CanCreateProductionBlock(
            aurzola::security::MAINNET_CHAIN_IDENTITY_POLICY, tip,
            initial_download, transport_ready);
}

bool SubmitAuthenticatedStakeCandidate(
    ChainstateManager& manager, const CBlock& block,
    const std::function<bool()>& session_guard,
    const std::function<bool()>& transport_ready, bool mainnet_opted_in)
{
    if (!StakeSubmissionPolicyEnabled(manager, mainnet_opted_in) || !session_guard || !transport_ready ||
        !session_guard() || !transport_ready() || !block.IsProofOfStake()) return false;
    const auto admission = [&] {
        AssertLockHeld(::cs_main);
        const auto* tip = manager.ActiveChain().Tip();
        return !manager.m_interrupt && !manager.m_blockman.LoadingBlocks() &&
            tip && tip == manager.m_best_header && tip->IsValid(BLOCK_VALID_SCRIPTS) &&
            tip->GetBlockTime() >= GetTime() - 2 * 60 * 60 &&
            tip->GetBlockHash() == block.hashPrevBlock && session_guard() &&
            StakeSubmissionPolicyReady(manager, tip,
                manager.IsInitialBlockDownload(), transport_ready(), mainnet_opted_in);
    };
    // Full validation and independently rechecked admission are mandatory
    // for both local qualification and any future separately approved mainnet policy.
    if (!WITH_LOCK(::cs_main, return admission())) return false;
    const auto id = block.GetHash();
    if (!manager.ProcessNewBlock(std::make_shared<const CBlock>(block),
            true, true, nullptr, admission)) return false;
    LOCK(::cs_main);
    const auto* accepted = manager.m_blockman.LookupBlockIndex(id);
    return accepted && manager.ActiveChain().Contains(accepted);
}
} // namespace sestovi::producer
