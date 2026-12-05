// SPDX-License-Identifier: MIT
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <util/strencodings.h>
#include <boost/test/unit_test.hpp>
#include <algorithm>
#include <span>
#include <string>

BOOST_AUTO_TEST_SUITE(asveru_wire_tests)
BOOST_AUTO_TEST_CASE(hopium_genesis_wire)
{
    const std::string header{"010000000000000000000000000000000000000000000000000000000000000000000000374aa4595505b726d22c57a210ab47daf05a9146c4b8669278efdc105f6c5bcebbb3ac67ffff0f1e275c0800"};
    const std::string tx{"01000000bbb3ac67010000000000000000000000000000000000000000000000000000000000000000ffffffff3000012a2c3132203032203230323520546865206c617374207468696e672072656d61696e696e672077617320686f7065ffffffff0100000000000000000000000000"};
    const auto bytes = ParseHex(header + "01" + tx + "00");
    DataStream in{bytes};
    CBlock block;
    in >> TX_NO_WITNESS(block);
    BOOST_REQUIRE(in.empty());
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
    BOOST_CHECK_EQUAL(block.vtx[0]->nTime, 1739371451U);
    BOOST_CHECK_EQUAL(block.vtx[0]->GetHash().ToString(), "ce5b6c5f10dcef789266b8c446915af0da47ab10a2572cd226b7055559a44a37");
    BOOST_CHECK_EQUAL(block.GetHash().ToString(), "00000270333dc42277a321c31bf0107115d8d6b551279e4c13c187a36ec6e133");
    BOOST_CHECK(block.IsProofOfWork());
    BOOST_CHECK(block.vchBlockSig.empty());
    DataStream out;
    out << TX_NO_WITNESS(block);
    const auto expected = std::as_bytes(std::span{bytes});
    BOOST_CHECK(std::equal(out.begin(),out.end(),expected.begin(),expected.end()));
    block.vchBlockSig = {0x30,0x06,0x02,0x01,0x01,0x02,0x01,0x01};
    DataStream signed_stream;
    signed_stream << TX_NO_WITNESS(block);
    CBlock decoded;
    signed_stream >> TX_NO_WITNESS(decoded);
    BOOST_CHECK(signed_stream.empty());
    BOOST_CHECK(decoded.vchBlockSig == block.vchBlockSig);
    BOOST_CHECK(decoded.GetHash() == block.GetHash());
}
BOOST_AUTO_TEST_CASE(transaction_time_predicate)
{
    BOOST_CHECK(HopiumHasTxTime(1));
    BOOST_CHECK(HopiumHasTxTime(0xffffffffU));
    BOOST_CHECK(!HopiumHasTxTime(2));
    CMutableTransaction tx;
    tx.version = 1;
    tx.nTime = 1739371451U;
    tx.vin.resize(1);
    tx.vout.emplace_back(0, CScript{});
    const auto id1 = tx.GetHash();
    ++tx.nTime;
    BOOST_CHECK(id1 != tx.GetHash());
    tx.version = 2;
    const auto id2 = tx.GetHash();
    ++tx.nTime;
    BOOST_CHECK(id2 == tx.GetHash());
    BOOST_CHECK_EQUAL(CTransaction(tx).nTime, 0U);
}
BOOST_AUTO_TEST_SUITE_END()
