// SPDX-License-Identifier: MIT
#include <consensus/asveru_stored_stake.h>
#include <key.h>
#include <test/util/setup_common.h>
#include <boost/test/unit_test.hpp>
BOOST_FIXTURE_TEST_SUITE(asveru_stored_stake_tests, BasicTestingSetup)
BOOST_AUTO_TEST_CASE(authenticated_stake_data_not_pow)
{
    Consensus::Params p{};
    p.asveru_pos_limit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
    p.asveru_pos_limit_v2 = p.asveru_pos_limit;
    CKey key;
    key.MakeNewKey(true);
    const auto pub = key.GetPubKey();
    const std::vector<unsigned char> bytes(pub.begin(), pub.end());
    CBlock block;
    block.nVersion = 7;
    block.nTime = 1739372000;
    block.nBits = 0x1e0fffff;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.emplace_back(0, CScript{});
    block.vtx.push_back(MakeTransactionRef(cb));
    CMutableTransaction stake;
    stake.vin.emplace_back(COutPoint(Txid::FromUint256(uint256{1}), 0));
    stake.vout.emplace_back(0, CScript{});
    stake.vout.emplace_back(1, CScript() << bytes << OP_CHECKSIG);
    block.vtx.push_back(MakeTransactionRef(stake));
    block.hashMerkleRoot = BlockMerkleRoot(block);
    p.powLimit = p.asveru_pos_limit;
    while (CheckProofOfWork(block.GetPoWHash(), block.nBits, p)) ++block.nNonce;
    BOOST_REQUIRE(key.Sign(block.GetHash(), block.vchBlockSig));
    BOOST_CHECK(asveru::consensus::check_stored_stake_block(block, p));
    auto modified = block;
    modified.hashMerkleRoot = uint256{42};
    BOOST_CHECK(!asveru::consensus::check_stored_stake_block(modified, p));
    modified = block;
    modified.vchBlockSig.clear();
    BOOST_CHECK(!asveru::consensus::check_stored_stake_block(modified, p));
    modified = block;
    modified.nBits = 0;
    BOOST_CHECK(!asveru::consensus::check_stored_stake_block(modified, p));
}
BOOST_AUTO_TEST_SUITE_END()
