// SPDX-License-Identifier: MIT
#include "test/test_bitcoin.h"
#include "pos.h"
#include "key.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "consensus/validation.h"
#include "main.h"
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

BOOST_AUTO_TEST_SUITE_END()
