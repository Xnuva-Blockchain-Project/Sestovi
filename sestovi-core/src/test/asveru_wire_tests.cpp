// SPDX-License-Identifier: MIT
#include <sestovi/headers_wire.h>
#include <sestovi/headers_retry.h>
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
// Canonical Zeus fixture; genesis hash independently derived from the legacy wire fields.
BOOST_AUTO_TEST_CASE(zeus_genesis_wire)
{
    const auto bytes = ParseHex("010000000000000000000000000000000000000000000000000000000000000000000000b71230ec4d95df5e5d1f0280c0f07742591b32827c150aefba1c446501c7def44510a667ffff0f1e0e960e0001010000004510a667010000000000000000000000000000000000000000000000000000000000000000ffffffff4900012a455468652054656c6567726170682030362030322032303235204272697461696e20697320696e65786f7261626c792068656164696e6720666f722062616e6b727570746379ffffffff010000000000000000000000000000");
    DataStream wire{bytes};
    CBlock decoded;
    wire >> TX_NO_WITNESS(decoded);
    BOOST_REQUIRE(wire.empty());
    BOOST_REQUIRE_EQUAL(decoded.vtx.size(), 1U);
    BOOST_CHECK_EQUAL(decoded.GetHash().ToString(), "000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee");
    BOOST_CHECK_EQUAL(decoded.vtx[0]->GetHash().ToString(), "f4dec70165441cbaef0a157c82321b594277f0c080021f5d5edf954dec3012b7");
    BOOST_CHECK_EQUAL(decoded.vtx[0]->nTime, 1738936389U);
    BOOST_CHECK(decoded.IsProofOfWork());
    DataStream out;
    out << TX_NO_WITNESS(decoded);
    const auto expected = std::as_bytes(std::span{bytes});
    BOOST_CHECK(std::equal(out.begin(), out.end(), expected.begin(), expected.end()));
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

BOOST_AUTO_TEST_CASE(zeus_headers_envelope)
{
    CBlockHeader first;
    first.nVersion = 1;
    first.nNonce = 12345;

    CBlockHeader second = first;
    second.hashPrevBlock = first.GetHash();
    second.nNonce = 67890;

    DataStream wire;
    std::vector<CBlock> sent{
        CBlock(first), CBlock(second)
    };

    wire << TX_NO_WITNESS(sent);

    BOOST_REQUIRE_EQUAL(ReadCompactSize(wire), 2U);

    CBlockHeader decoded_first;
    CBlockHeader decoded_second;

    ReadSestoviHeaderEntry(wire, decoded_first);
    ReadSestoviHeaderEntry(wire, decoded_second);

    BOOST_CHECK(wire.empty());
    BOOST_CHECK(decoded_first.GetHash() == first.GetHash());
    BOOST_CHECK(decoded_second.GetHash() == second.GetHash());
    BOOST_CHECK(decoded_second.hashPrevBlock ==
                decoded_first.GetHash());

    DataStream truncated;
    truncated << first;
    WriteCompactSize(truncated, 0);

    BOOST_CHECK_THROW(
        ReadSestoviHeaderEntry(truncated, decoded_first),
        std::ios_base::failure
    );
}

BOOST_AUTO_TEST_CASE(zeus_provisional_headers_retry)
{
    using sestovi::net::RetryProvisionalHeaders;
    bool pending=true;
    unsigned requests=0;
    bool send_allowed=false;
    const auto send=[&] { ++requests; return send_allowed; };

    // No duplicate requests while a candidate is outstanding or before
    // the delay elapses.
    BOOST_CHECK(!RetryProvisionalHeaders(pending,true,1,true,true,send));
    BOOST_CHECK(!RetryProvisionalHeaders(pending,false,1,false,true,send));
    BOOST_CHECK(pending);
    BOOST_CHECK_EQUAL(requests,0U);

    // GETHEADERS throttle or unavailable tip: preserve the pending retry.
    BOOST_CHECK(!RetryProvisionalHeaders(pending,false,1,true,true,send));
    BOOST_CHECK(pending);
    BOOST_CHECK_EQUAL(requests,1U);
    send_allowed=true;
    BOOST_CHECK(!RetryProvisionalHeaders(pending,false,1,true,true,send));
    BOOST_CHECK(!pending);
    BOOST_CHECK_EQUAL(requests,2U);
    BOOST_CHECK(!RetryProvisionalHeaders(pending,false,1,true,true,send));
    BOOST_CHECK_EQUAL(requests,2U);

    // Two failures yield only an ordinary automatic outbound peer,
    // without ever issuing another request or banning the peer.
    pending=true;
    BOOST_CHECK(RetryProvisionalHeaders(pending,false,2,true,true,send));
    BOOST_CHECK(!pending);
    pending=true;
    BOOST_CHECK(!RetryProvisionalHeaders(pending,false,2,true,false,send));
    BOOST_CHECK(!pending);
    BOOST_CHECK_EQUAL(requests,2U);
}

BOOST_AUTO_TEST_SUITE_END()
