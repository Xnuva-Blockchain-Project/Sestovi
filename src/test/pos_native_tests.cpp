// SPDX-License-Identifier: MIT
#include "test/test_bitcoin.h"
#include "pos.h"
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

BOOST_AUTO_TEST_SUITE_END()
