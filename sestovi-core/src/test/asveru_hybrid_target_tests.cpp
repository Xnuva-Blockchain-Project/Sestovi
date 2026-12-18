// SPDX-License-Identifier: MIT
#include <consensus/asveru_hybrid_target.h>
#include <consensus/asveru_stake_validation.h>
#include <streams.h>
#include <hash.h>
#include <kernel/chainparams.h>
#include <node/miner.h>
#include <boost/test/unit_test.hpp>
#include <array>
#include <optional>
using namespace asveru::consensus;

BOOST_AUTO_TEST_SUITE(asveru_hybrid_target_tests)
BOOST_AUTO_TEST_CASE(historical_reorganization_height_boundary)
{
    Consensus::Params policy{};
    // Mainnet and testnet use 500; historical regtest uses 50.
    for (const int limit : {500, 50}) {
        policy.asveru_max_reorganization_depth = limit;
        BOOST_CHECK(policy.AsveruReorganizationHeightAllowed(1000, 1001));
        BOOST_CHECK(policy.AsveruReorganizationHeightAllowed(1000, 1000));
        BOOST_CHECK(policy.AsveruReorganizationHeightAllowed(1000, 1000 - limit + 1));
        BOOST_CHECK(!policy.AsveruReorganizationHeightAllowed(1000, 1000 - limit));
        BOOST_CHECK(!policy.AsveruReorganizationHeightAllowed(1000, 1000 - limit - 1));
        BOOST_CHECK(policy.AsveruReorganizationHeightAllowed(-1, 0));
    }
}
BOOST_AUTO_TEST_CASE(historical_mixed_ancestry)
{
    constexpr uint32_t bits = 0x1d00ffff;
    constexpr uint32_t time = 1739372000;
    const auto limit = xnuva::pos::decode_compact(0x1e0fffff);
    const HybridTargetPolicy policy{limit,limit,limit,120,120,3600,
                                   1739371451,1739371452,1739371453,false,false};
    std::array<CBlockIndex,5> chain;
    for (size_t i=0;i<chain.size();++i) {
        chain[i].nHeight = static_cast<int>(i);
        chain[i].nBits = bits;
        chain[i].nTime = time+static_cast<uint32_t>((i/2)*120+(i%2)*30);
        if (i) chain[i].pprev = &chain[i-1];
    }
    const auto resolve=[](const CBlockIndex& p)->std::optional<ProofKind> {
        return p.nHeight%2 ? ProofKind::work : ProofKind::stake;
    };
    const auto work=next_hybrid_target(&chain[4],ProofKind::work,policy,resolve);
    const auto stake=next_hybrid_target(&chain[4],ProofKind::stake,policy,resolve);
    BOOST_REQUIRE(work);
    BOOST_REQUIRE(stake);
    BOOST_CHECK_EQUAL(*work,bits);
    BOOST_CHECK_EQUAL(*stake,bits);
    const auto genesis=next_hybrid_target(nullptr,ProofKind::work,policy,resolve);
    BOOST_REQUIRE(genesis);
    BOOST_CHECK_EQUAL(*genesis,0x1e0fffffU);
    BOOST_CHECK(!next_hybrid_target(nullptr,ProofKind::stake,policy,resolve));
    const auto initial=next_hybrid_target(&chain[1],ProofKind::stake,policy,resolve);
    BOOST_REQUIRE(initial);
    BOOST_CHECK_EQUAL(*initial,0x1e0fffffU);
    const auto unknown=[](const CBlockIndex& p)->std::optional<ProofKind> {
        if(p.nHeight==4) return {};
        return p.nHeight%2 ? ProofKind::work : ProofKind::stake;
    };
    BOOST_CHECK(!next_hybrid_target(&chain[4],ProofKind::work,policy,unknown));
    auto fixed=policy;
    fixed.no_pos_retarget=true;
    chain[4].nTime+=3600;
    const auto fixed_stake=next_hybrid_target(&chain[4],ProofKind::stake,fixed,resolve);
    BOOST_REQUIRE(fixed_stake);
    BOOST_CHECK_EQUAL(*fixed_stake,bits);
    const auto adjusted=next_hybrid_target(&chain[4],ProofKind::stake,policy,resolve);
    BOOST_REQUIRE(adjusted);
    BOOST_CHECK_GT(*adjusted,bits);
    BOOST_CHECK(!policy.v2(1739371452));
    BOOST_CHECK(policy.v2(1739371453));
    BOOST_CHECK(!policy.v3(1739371453));
    BOOST_CHECK(policy.v3(1739371454));
}
BOOST_AUTO_TEST_CASE(sestovi_work_template_uses_hybrid_ancestry)
{
    LOCK(cs_main);
    const auto chainparams = CChainParams::Main();
    const auto& params = chainparams->GetConsensus();
    std::array<CBlockIndex, 5> chain;
    for (size_t i = 0; i < chain.size(); ++i) {
        auto& entry = chain[i];
        entry.nHeight = static_cast<int>(i);
        entry.nTime = 1738937000U + static_cast<uint32_t>((i / 2) * 300 + (i % 2) * 30);
        entry.nBits = i % 2 ? 0x1d00ffffU : 0x1c0fffffU;
        entry.nStatus = BLOCK_VALID_TRANSACTIONS | BLOCK_ASVERU_PROOF_KNOWN;
        if (i && i % 2 == 0) entry.nStatus |= BLOCK_ASVERU_PROOF_STAKE;
        if (i) entry.pprev = &chain[i - 1];
    }
    const auto expected = next_hybrid_target(&chain.back(), ProofKind::work,
        native_policy(params), indexed_proof);
    BOOST_REQUIRE(expected);
    BOOST_CHECK_NE(*expected, chain.back().nBits);
    CBlockHeader candidate;
    candidate.nBits = chain.back().nBits;
    candidate.nTime = chain.back().nTime;
    node::UpdateTime(&candidate, params, &chain.back());
    BOOST_CHECK_EQUAL(candidate.nBits, *expected);
    BOOST_CHECK_GT(candidate.GetBlockTime(), chain.back().GetSestoviPastTimeLimit());
    chain.back().nStatus &= ~BLOCK_ASVERU_PROOF_KNOWN;
    BOOST_CHECK_THROW(node::UpdateTime(&candidate, params, &chain.back()), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(native_index_metadata_and_modifier)
{
    LOCK(cs_main);
    CBlockIndex index;
    index.nStatus = BLOCK_VALID_TRANSACTIONS;
    BOOST_CHECK(!indexed_proof(index));
    index.nStatus |= BLOCK_ASVERU_PROOF_KNOWN;
    BOOST_REQUIRE(indexed_proof(index));
    BOOST_CHECK(*indexed_proof(index) == ProofKind::work);
    index.nStatus |= BLOCK_ASVERU_PROOF_STAKE;
    BOOST_CHECK(*indexed_proof(index) == ProofKind::stake);
    index.nStatus |= BLOCK_ASVERU_MODIFIER_KNOWN;
    index.asveru_stake_modifier = uint256{42};
    DataStream stream;
    stream << CDiskBlockIndex{&index};
    CDiskBlockIndex decoded;
    stream >> decoded;
    BOOST_CHECK(stream.empty());
    BOOST_CHECK(decoded.asveru_stake_modifier == index.asveru_stake_modifier);
    BOOST_CHECK(decoded.nStatus & BLOCK_ASVERU_MODIFIER_KNOWN);

    // A modifier-free header index retains the old record layout.
    index.nStatus = BLOCK_VALID_TREE;
    DataStream header_stream;
    header_stream << CDiskBlockIndex{&index};
    CDiskBlockIndex header;
    header_stream >> header;
    BOOST_CHECK(header_stream.empty());
    BOOST_CHECK(!(header.nStatus & BLOCK_ASVERU_MODIFIER_KNOWN));

    CBlock block;
    block.nVersion = 7;
    const uint256 parent_hash{7};
    index.phashBlock = &parent_hash;
    block.hashPrevBlock = parent_hash;
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vout.emplace_back(0, CScript{});
    block.vtx.push_back(MakeTransactionRef(coinbase));
    const uint256 previous{9};
    const auto result = next_stake_modifier(block, &index, previous);
    BOOST_REQUIRE(result);
    BOOST_CHECK(*result == (HashWriter{} << block.GetHash() << previous).GetHash());
    BOOST_CHECK(!next_stake_modifier(block, &index, std::nullopt));
}
BOOST_AUTO_TEST_SUITE_END()
