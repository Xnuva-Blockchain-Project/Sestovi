// SPDX-License-Identifier: MIT
#include <consensus/asveru_block_signature.h>
#include <consensus/merkle.h>
#include <key.h>
#include <chain.h>
#include <streams.h>
#include <validation.h>
#include <consensus/validation.h>
#include <test/util/setup_common.h>
#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(asveru_block_signature_tests, BasicTestingSetup)
BOOST_AUTO_TEST_CASE(historical_signature_formats)
{
    using asveru::consensus::check_block_signature;
    CKey key;
    key.MakeNewKey(true);
    const auto pub=key.GetPubKey();
    const std::vector<unsigned char> bytes(pub.begin(),pub.end());
    CBlock block;
    block.nVersion=7;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.emplace_back(0,CScript{});
    block.vtx.push_back(MakeTransactionRef(cb));
    BOOST_CHECK(check_block_signature(block));
    block.vchBlockSig={1};
    BOOST_CHECK(!check_block_signature(block));

    CMutableTransaction stake;
    stake.vin.emplace_back(COutPoint(Txid::FromUint256(uint256{1}),0));
    stake.vout.emplace_back(0,CScript{});
    stake.vout.emplace_back(1,CScript{});
    const auto sign=[&](const CScript& script) {
        stake.vout[1].scriptPubKey=script;
        block.vtx.resize(1);
        block.vtx.push_back(MakeTransactionRef(stake));
        block.hashMerkleRoot=BlockMerkleRoot(block);
        block.vchBlockSig.clear();
        BOOST_REQUIRE(key.Sign(block.GetHash(),block.vchBlockSig));
    };
    sign(CScript()<<bytes<<OP_CHECKSIG);
    BOOST_CHECK(check_block_signature(block));
    block.nNonce++;
    BOOST_CHECK(!check_block_signature(block));
    block.nNonce--;
    BOOST_CHECK(check_block_signature(block));
    block.vchBlockSig.clear();
    BOOST_CHECK(!check_block_signature(block));

    CScript nonminimal;
    nonminimal.push_back(OP_PUSHDATA1);
    nonminimal.push_back(static_cast<unsigned char>(bytes.size()));
    nonminimal.insert(nonminimal.end(),bytes.begin(),bytes.end());
    nonminimal<<OP_CHECKSIG;
    sign(nonminimal);
    BOOST_CHECK(check_block_signature(block));

    sign(CScript()<<OP_RETURN<<bytes<<OP_1);
    BOOST_CHECK(check_block_signature(block));
    sign(CScript()<<OP_RETURN<<bytes<<OP_CHECKSIG);
    BOOST_CHECK(!check_block_signature(block));
    sign(CScript()<<OP_RETURN<<std::vector<unsigned char>{1,2,3});
    BOOST_CHECK(!check_block_signature(block));
    sign(CScript()<<bytes<<OP_CHECKSIG<<OP_1);
    BOOST_CHECK(!check_block_signature(block));
}
BOOST_AUTO_TEST_CASE(proof_metadata_disk_roundtrip)
{
    LOCK(cs_main);
    CBlockIndex index;
    index.nStatus = BLOCK_VALID_TRANSACTIONS | BLOCK_ASVERU_PROOF_KNOWN | BLOCK_ASVERU_PROOF_STAKE;
    CDiskBlockIndex disk{&index};
    DataStream stream;
    stream << disk;
    CDiskBlockIndex recovered;
    stream >> recovered;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK((recovered.nStatus & BLOCK_ASVERU_PROOF_KNOWN) != 0);
    BOOST_CHECK((recovered.nStatus & BLOCK_ASVERU_PROOF_STAKE) != 0);
    BOOST_CHECK((recovered.nStatus & BLOCK_VALID_MASK) == BLOCK_VALID_TRANSACTIONS);
}
BOOST_AUTO_TEST_SUITE_END()
