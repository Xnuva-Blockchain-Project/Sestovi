// SPDX-License-Identifier: MIT
#include "test/test_bitcoin.h"
#include "pos.h"
#include "pow.h"
#include <algorithm>
#include "key.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "consensus/validation.h"
#include "main.h"
#include "chain.h"
#include "chainparams.h"
#include "coins.h"
#include "consensus/merkle.h"
#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(pos_native_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(coinstake_signature_and_invalid_input)
{
    CKey key, wrong;
    key.MakeNewKey(true);
    wrong.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const CScript locking = CScript() << std::vector<unsigned char>(pub.begin(), pub.end()) << OP_CHECKSIG;
    CMutableTransaction funding;
    funding.nVersion = 1;
    funding.nTime = 1738936400;
    funding.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    funding.vout.push_back(CTxOut(10 * COIN, locking));
    const CTransaction previous(funding);
    CMutableTransaction stake;
    stake.nVersion = 1;
    stake.nTime = 1738936416;
    stake.vin.push_back(CTxIn(COutPoint(previous.GetHash(), 0)));
    stake.vout.push_back(CTxOut(0, CScript()));
    stake.vout.push_back(CTxOut(10 * COIN, locking));
    const uint256 digest = SignatureHash(locking, CTransaction(stake), 0, SIGHASH_ALL, 0);
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(key.Sign(digest, sig));
    sig.push_back(SIGHASH_ALL);
    stake.vin[0].scriptSig = CScript() << sig;
    const CTransaction valid(stake);
    BOOST_REQUIRE(valid.IsCoinStake());
    BOOST_CHECK(VerifySignature(previous, valid, 0, SCRIPT_VERIFY_NONE, 0));
    BOOST_CHECK(!VerifySignature(previous, valid, 1, SCRIPT_VERIFY_NONE, 0));
    CMutableTransaction invalid(stake);
    invalid.vin[0].prevout.n = 99;
    BOOST_CHECK(!VerifySignature(previous, CTransaction(invalid), 0, SCRIPT_VERIFY_NONE, 0));
    invalid = stake;
    invalid.vin[0].prevout.hash = uint256S("02");
    BOOST_CHECK(!VerifySignature(previous, CTransaction(invalid), 0, SCRIPT_VERIFY_NONE, 0));
    invalid = stake;
    invalid.vout[1].nValue++;
    BOOST_CHECK(!VerifySignature(previous, CTransaction(invalid), 0, SCRIPT_VERIFY_NONE, 0));
    BOOST_REQUIRE(wrong.Sign(digest, sig));
    sig.push_back(SIGHASH_ALL);
    invalid = stake;
    invalid.vin[0].scriptSig = CScript() << sig;
    BOOST_CHECK(!VerifySignature(previous, CTransaction(invalid), 0, SCRIPT_VERIFY_NONE, 0));
    CValidationState state;
    BOOST_CHECK(!CheckProofOfStake(nullptr, valid, 0x1e0fffff, state, stake.nTime));
}

BOOST_AUTO_TEST_CASE(missing_parent_and_cache)
{
    const COutPoint prevout(uint256S("01"), 0);
    std::map<COutPoint, CStakeCache> cache;
    CacheKernel(cache, prevout, nullptr);
    BOOST_CHECK(cache.empty());
    cache.insert({prevout,CStakeCache(1,COIN)});
    BOOST_CHECK(!CheckKernel(nullptr,0x1e0fffff,16,prevout,cache));
    BOOST_CHECK(!CheckStakeKernelHash(nullptr,0x1e0fffff,1,COIN,prevout,16));
    BOOST_CHECK(ComputeStakeModifier(nullptr,uint256S("01")).IsNull());
}


BOOST_AUTO_TEST_CASE(block_signature_native_paths)
{
    CKey key, wrong;
    key.MakeNewKey(true);
    wrong.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const std::vector<unsigned char> pubbytes(pub.begin(), pub.end());
    const CScript pay = CScript() << pubbytes << OP_CHECKSIG;
    const uint32_t timestamp = 1738936416;
    CMutableTransaction cb;
    cb.nVersion = 1;
    cb.nTime = timestamp;
    cb.vin.push_back(CTxIn(COutPoint(), CScript() << OP_1 << OP_1));
    cb.vout.push_back(CTxOut(0, CScript()));
    CMutableTransaction stake;
    stake.nVersion = 1;
    stake.nTime = timestamp;
    stake.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    stake.vout.push_back(CTxOut(0, CScript()));
    stake.vout.push_back(CTxOut(10 * COIN, pay));
    const auto make_block = [&](const CMutableTransaction& tx) {
        CBlock block;
        block.nVersion = 7;
        block.nTime = timestamp;
        block.nBits = 0x1e0fffff;
        block.hashPrevBlock = uint256S("02");
        block.vtx.push_back(CTransaction(cb));
        block.vtx.push_back(CTransaction(tx));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    };
    // Test the actual context-independent block validation entry point.
    // No PoW or kernel acceptance is claimed by this synthetic fixture.
    const auto accepted = [](const CBlock& block) {
        CValidationState state;
        return CheckBlock(block, state, Params().GetConsensus(), false, true, true);
    };
    const auto bad_signature = [](const CBlock& block) {
        CValidationState state;
        BOOST_CHECK(!CheckBlock(block, state, Params().GetConsensus(), false, true, true));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-block-signature");
    };
    CBlock valid = make_block(stake);
    BOOST_REQUIRE(valid.IsProofOfStake());
    BOOST_REQUIRE(key.Sign(valid.GetHash(), valid.vchBlockSig));
    BOOST_REQUIRE(accepted(valid));

    CBlock invalid = valid;
    invalid.vchBlockSig.clear();
    bad_signature(invalid);
    invalid = valid;
    BOOST_REQUIRE(wrong.Sign(invalid.GetHash(), invalid.vchBlockSig));
    bad_signature(invalid);
    invalid = valid;
    ++invalid.nNonce;
    bad_signature(invalid);

    stake.vout[1] = CTxOut(0, CScript() << OP_RETURN << pubbytes);
    CBlock tagged = make_block(stake);
    BOOST_REQUIRE(key.Sign(tagged.GetHash(), tagged.vchBlockSig));
    BOOST_REQUIRE(accepted(tagged));
    BOOST_REQUIRE(wrong.Sign(tagged.GetHash(), tagged.vchBlockSig));
    bad_signature(tagged);

    stake.vout[1] = CTxOut(0, CScript() << OP_RETURN << std::vector<unsigned char>(3, 1));
    invalid = make_block(stake);
    BOOST_REQUIRE(key.Sign(invalid.GetHash(), invalid.vchBlockSig));
    bad_signature(invalid);

    CBlock work = valid;
    work.vtx.resize(1);
    work.hashMerkleRoot = BlockMerkleRoot(work);
    BOOST_REQUIRE(work.IsProofOfWork());
    bad_signature(work);
    work.vchBlockSig.clear();
    BOOST_CHECK(accepted(work));
}

BOOST_AUTO_TEST_CASE(candidate_ancestry_and_stake_utxo_primitives)
{
    // Two branches at identical heights: height is not proof of ancestry.
    CBlockIndex root, left, right, left_tip;
    left.pprev = &root;
    left.nHeight = 1;
    left.BuildSkip();
    right.pprev = &root;
    right.nHeight = 1;
    right.BuildSkip();
    left_tip.pprev = &left;
    left_tip.nHeight = 2;
    left_tip.BuildSkip();
    BOOST_CHECK(left_tip.GetAncestor(1) == &left);
    BOOST_CHECK(left_tip.GetAncestor(1) != &right);
    BOOST_CHECK(left_tip.GetAncestor(0) == &root);

    // Use the same UTXO cache predicate called by ConnectBlock.
    CCoinsView base;
    CCoinsViewCache view(&base);
    CMutableTransaction funding;
    funding.nVersion = 1;
    funding.nTime = 1738936400;
    funding.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    funding.vout.push_back(CTxOut(10 * COIN, CScript() << OP_TRUE));
    const CTransaction previous(funding);
    const uint256 txid = previous.GetHash();
    CMutableTransaction stake;
    stake.nVersion = 1;
    stake.nTime = 1738936416;
    stake.vin.push_back(CTxIn(COutPoint(txid, 0)));
    stake.vout.push_back(CTxOut(0, CScript()));
    stake.vout.push_back(CTxOut(10 * COIN, CScript() << OP_TRUE));
    BOOST_REQUIRE(CTransaction(stake).IsCoinStake());
    BOOST_CHECK(!view.HaveInputs(CTransaction(stake)));
    {
        CCoinsModifier coins = view.ModifyCoins(txid);
        *coins = CCoins(previous, 1);
    }
    BOOST_CHECK(view.HaveInputs(CTransaction(stake)));
    {
        CCoinsModifier coins = view.ModifyCoins(txid);
        BOOST_REQUIRE(coins->Spend(0));
    }
    BOOST_CHECK(!view.HaveInputs(CTransaction(stake)));
    // Restoring the synthetic prior view models availability after undo;
    // this is not a full DisconnectBlock/reorganisation test.
    {
        CCoinsModifier coins = view.ModifyCoins(txid);
        *coins = CCoins(previous, 1);
    }
    BOOST_CHECK(view.HaveInputs(CTransaction(stake)));
    stake.vin.push_back(stake.vin[0]);
    CValidationState duplicate;
    BOOST_CHECK(!CheckTransaction(CTransaction(stake), duplicate));
    BOOST_CHECK_EQUAL(duplicate.GetRejectReason(), "bad-txns-inputs-duplicate");
}


namespace {
struct ConnectedStakeSetup : public TestingSetup {
    const bool oldTxIndex;
    CKey key;
    CScript pay;

    ConnectedStakeSetup() : TestingSetup(CBaseChainParams::REGTEST), oldTxIndex(fTxIndex)
    {
        // Use the native transaction index even after a funding output is spent.
        fTxIndex = true;
        key.MakeNewKey(true);
        const CPubKey pub = key.GetPubKey();
        pay = CScript() << std::vector<unsigned char>(pub.begin(), pub.end()) << OP_CHECKSIG;
    }
    ~ConnectedStakeSetup() { fTxIndex = oldTxIndex; }

    CMutableTransaction Coinbase(CBlockIndex* parent, uint32_t time, bool stake)
    {
        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.nTime = time;
        tx.vin.push_back(CTxIn(COutPoint(), CScript() << (parent->nHeight + 1) << OP_0));
        tx.vout.push_back(stake ? CTxOut(0, CScript()) : CTxOut(GetProofOfWorkSubsidy(), pay));
        return tx;
    }

    CBlock WorkBlock(CBlockIndex* parent)
    {
        CBlock block;
        block.nVersion = 7;
        block.hashPrevBlock = parent->GetBlockHash();
        block.nTime = parent->nTime + 16;
        block.nBits = GetNextTargetRequired(parent, &block, Params().GetConsensus(), false);
        block.vtx.push_back(CTransaction(Coinbase(parent, block.nTime, false)));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        // Historical Scrypt PoW is distinct from the v7 block identifier.
        const uint32_t maxNonce = 1U << 22;
        while (block.nNonce < maxNonce &&
               !CheckProofOfWork(block.GetPoWHash(), block.nBits, Params().GetConsensus()))
            ++block.nNonce;
        BOOST_REQUIRE(block.nNonce < maxNonce);
        return block;
    }

    CBlock StakeBlock(CBlockIndex* parent, const CTransaction& funding,
                      CAmount reward, uint32_t after = 0)
    {
        CBlock block;
        block.nVersion = 7;
        block.hashPrevBlock = parent->GetBlockHash();
        block.nTime = (std::max(parent->nTime, after) & ~uint32_t(15)) + 16;
        block.nBits = GetNextTargetRequired(parent, &block, Params().GetConsensus(), true);
        const COutPoint out(funding.GetHash(), 0);
        // Bounded kernel search; no modification of regtest target or maturity.
        unsigned int attempts = 0;
        while (attempts < 4096 &&
               !CheckStakeKernelHash(parent, block.nBits, funding.nTime,
                                     funding.vout[0].nValue, out, block.nTime)) {
            ++attempts;
            block.nTime += 16;
        }
        BOOST_REQUIRE(attempts < 4096);
        CMutableTransaction tx;
        tx.nVersion = 1;
        tx.nTime = block.nTime;
        tx.vin.push_back(CTxIn(out));
        tx.vout.push_back(CTxOut(0, CScript()));
        tx.vout.push_back(CTxOut(funding.vout[0].nValue + reward, pay));
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(SignatureHash(pay, CTransaction(tx), 0, SIGHASH_ALL, 0), sig));
        sig.push_back(SIGHASH_ALL);
        tx.vin[0].scriptSig = CScript() << sig;
        block.vtx.push_back(CTransaction(Coinbase(parent, block.nTime, true)));
        block.vtx.push_back(CTransaction(tx));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        BOOST_REQUIRE(key.Sign(block.GetHash(), block.vchBlockSig));
        return block;
    }

    void AcceptTip(const CBlock& block)
    {
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(ProcessNewBlock(state, Params(), nullptr, &block, true, nullptr, false),
                              state.GetRejectReason());
        // ProcessNewBlock success alone does not prove active-chain acceptance.
        BOOST_REQUIRE(chainActive.Tip());
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
        BOOST_CHECK(pcoinsTip->GetBestBlock() == block.GetHash());
    }

    bool Available(const COutPoint& out)
    {
        const CCoins* coins = pcoinsTip->AccessCoins(out.hash);
        return coins && coins->IsAvailable(out.n);
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(connected_stake_acceptance_and_undo, ConnectedStakeSetup)
{
    LOCK(cs_main);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), 0);
    const CBlock first = WorkBlock(chainActive.Tip());
    AcceptTip(first);
    const CTransaction funding = first.vtx[0];
    const COutPoint source(funding.GetHash(), 0);
    BOOST_REQUIRE(Available(source));

    const CBlock immature = StakeBlock(chainActive.Tip(), funding, 0);
    BOOST_REQUIRE(VerifySignature(funding, immature.vtx[1], 0, SCRIPT_VERIFY_NONE, 0));
    CValidationState early;
    BOOST_CHECK(!CheckProofOfStake(chainActive.Tip(), immature.vtx[1],
                                  immature.nBits, early, immature.nTime));
    BOOST_CHECK(early.IsInvalid());

    // Mine exactly enough real Scrypt blocks to reach the historical regtest
    // maturity boundary; never insert fabricated UTXOs or fake chain indexes.
    const int maturity = Params().GetConsensus().nCoinbaseMaturity;
    BOOST_REQUIRE(maturity > 1);
    while (chainActive.Height() < maturity) {
        const CBlock block = WorkBlock(chainActive.Tip());
        AcceptTip(block);
    }
    CBlockIndex* parent = chainActive.Tip();
    const CAmount reward = GetProofOfStakeSubsidy(parent->nHeight + 1);
    const CBlock valid = StakeBlock(parent, funding, reward);
    CValidationState proof;
    BOOST_REQUIRE(CheckProofOfStake(parent, valid.vtx[1], valid.nBits, proof, valid.nTime));

    const CBlock excess = StakeBlock(parent, funding, reward + 1);
    CValidationState excessive;
    BOOST_CHECK(!TestBlockValidity(excessive, Params(), excess, parent, false, true, true));
    BOOST_CHECK_EQUAL(excessive.GetRejectReason(), "bad-cs-amount");
    BOOST_REQUIRE(Available(source));

    std::map<COutPoint, CStakeCache> cache;
    CacheKernel(cache, source, parent);
    BOOST_REQUIRE_EQUAL(cache.count(source), 1U);
    BOOST_CHECK(CheckKernel(parent, valid.nBits, valid.nTime, source, cache));

    AcceptTip(valid);
    const COutPoint credited(valid.vtx[1].GetHash(), 1);
    BOOST_CHECK(!Available(source));
    BOOST_REQUIRE(Available(credited));
    BOOST_CHECK_EQUAL(pcoinsTip->AccessCoins(credited.hash)->vout[1].nValue,
                      funding.vout[0].nValue + reward);
    BOOST_CHECK_EQUAL(pcoinsTip->AccessCoins(credited.hash)->nHeight, parent->nHeight + 1);

    const CBlock repeated = StakeBlock(chainActive.Tip(), funding, 0);
    CValidationState spent;
    BOOST_CHECK(!TestBlockValidity(spent, Params(), repeated, chainActive.Tip(), false, true, true));
    BOOST_CHECK_EQUAL(spent.GetRejectReason(), "bad-txns-inputs-missingorspent");

    // Use the actual chain invalidation path, which calls DisconnectTip and
    // DisconnectBlock and restores the disk-backed undo data.
    CValidationState undo;
    BOOST_REQUIRE(InvalidateBlock(undo, Params(), chainActive.Tip()));
    BOOST_REQUIRE(chainActive.Tip() == parent);
    BOOST_CHECK(pcoinsTip->GetBestBlock() == parent->GetBlockHash());
    BOOST_REQUIRE(Available(source));
    BOOST_CHECK(!Available(credited));
    BOOST_CHECK(CheckKernel(parent, valid.nBits, valid.nTime, source, cache));

    // A different signed stake on the restored parent must connect normally.
    const CBlock alternative = StakeBlock(parent, funding, reward, valid.nTime);
    BOOST_REQUIRE(alternative.GetHash() != valid.GetHash());
    AcceptTip(alternative);
    BOOST_CHECK(!Available(source));
    BOOST_CHECK(!Available(credited));
    const COutPoint alternativeCredit(alternative.vtx[1].GetHash(), 1);
    BOOST_REQUIRE(Available(alternativeCredit));
    CBlockIndex* alternativeIndex = chainActive.Tip();

    // Submit a competing PoS block at the same height and from the same
    // mature common-ancestor output. Do not invalidate the active branch.
    const CBlock competing = StakeBlock(parent, funding, reward, alternative.nTime);
    BOOST_REQUIRE(competing.GetHash() != alternative.GetHash());
    const COutPoint competingCredit(competing.vtx[1].GetHash(), 1);
    BOOST_REQUIRE(competingCredit.hash != alternativeCredit.hash);
    CValidationState side;
    BOOST_REQUIRE_MESSAGE(ProcessNewBlock(side, Params(), nullptr, &competing, true, nullptr, false),
                          side.GetRejectReason());
    const auto found = mapBlockIndex.find(competing.GetHash());
    BOOST_REQUIRE(found != mapBlockIndex.end());
    CBlockIndex* competingIndex = found->second;
    BOOST_REQUIRE(competingIndex->pprev == parent);
    BOOST_REQUIRE(competingIndex->IsProofOfStake());
    BOOST_REQUIRE(competingIndex->nStatus & BLOCK_HAVE_DATA);
    BOOST_REQUIRE(competingIndex->nChainWork == alternativeIndex->nChainWork);
    BOOST_REQUIRE(chainActive.Tip() == alternativeIndex);
    BOOST_CHECK(Available(alternativeCredit));
    BOOST_CHECK(!Available(competingCredit));

    // A real Scrypt extension gives the competing branch strictly greater
    // chainwork. Native best-chain selection must disconnect the old stake
    // and connect the competing stake and work block without manual invalidation.
    const CBlock extension = WorkBlock(competingIndex);
    AcceptTip(extension);
    BOOST_REQUIRE(chainActive.Tip()->nChainWork > alternativeIndex->nChainWork);
    BOOST_REQUIRE(chainActive.Tip()->pprev == competingIndex);
    BOOST_CHECK(chainActive.Contains(competingIndex));
    BOOST_CHECK(!chainActive.Contains(alternativeIndex));
    BOOST_CHECK(!(alternativeIndex->nStatus & BLOCK_FAILED_MASK));
    BOOST_CHECK(!Available(source));
    BOOST_CHECK(!Available(alternativeCredit));
    BOOST_REQUIRE(Available(competingCredit));
    BOOST_CHECK_EQUAL(pcoinsTip->AccessCoins(competingCredit.hash)->vout[1].nValue,
                      funding.vout[0].nValue + reward);
    BOOST_CHECK_EQUAL(pcoinsTip->AccessCoins(competingCredit.hash)->nHeight,
                      competingIndex->nHeight);
    BOOST_REQUIRE(Available(COutPoint(extension.vtx[0].GetHash(), 0)));

    // The original stake cache entry still exists, but even a valid kernel
    // must not allow a spent common-ancestor output to be connected again.
    BOOST_REQUIRE_EQUAL(cache.count(source), 1U);
    const CBlock replay = StakeBlock(chainActive.Tip(), funding, 0);
    CValidationState replayState;
    BOOST_CHECK(!TestBlockValidity(replayState, Params(), replay, chainActive.Tip(),
                                   false, true, true));
    BOOST_CHECK_EQUAL(replayState.GetRejectReason(), "bad-txns-inputs-missingorspent");
    BOOST_CHECK(!Available(source));
    BOOST_CHECK(Available(competingCredit));
}

BOOST_AUTO_TEST_SUITE_END()
