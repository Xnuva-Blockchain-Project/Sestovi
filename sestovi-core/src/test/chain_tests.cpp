// Copyright (c) The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <chain.h>
#include <chain_identity_security.h>
#include <consensus/pow/pow_algorithm.h>
#include <kernel/chainparams.h>
#include <array>
#include <test/util/setup_common.h>

#include <memory>

BOOST_FIXTURE_TEST_SUITE(chain_tests, BasicTestingSetup)

namespace {

const CBlockIndex* NaiveGetAncestor(const CBlockIndex* a, int height)
{
    while (a->nHeight > height) {
        a = a->pprev;
    }
    BOOST_REQUIRE_EQUAL(a->nHeight, height);
    return a;
}

const CBlockIndex* NaiveLastCommonAncestor(const CBlockIndex* a, const CBlockIndex* b)
{
    while (a->nHeight > b->nHeight) {
        a = a->pprev;
    }
    while (b->nHeight > a->nHeight) {
        b = b->pprev;
    }
    while (a != b) {
        BOOST_REQUIRE_EQUAL(a->nHeight, b->nHeight);
        a = a->pprev;
        b = b->pprev;
    }
    BOOST_REQUIRE_EQUAL(a, b);
    return a;
}

} // namespace

BOOST_AUTO_TEST_CASE(chain_test)
{
    FastRandomContext ctx;
    std::vector<std::unique_ptr<CBlockIndex>> block_index;
    // Run 10 iterations of the whole test.
    for (int i = 0; i < 10; ++i) {
        block_index.clear();
        // Create genesis block.
        auto genesis = std::make_unique<CBlockIndex>();
        genesis->nHeight = 0;
        block_index.push_back(std::move(genesis));
        // Create 10000 more blocks.
        for (int b = 0; b < 10000; ++b) {
            auto new_index = std::make_unique<CBlockIndex>();
            // 95% of blocks build on top of the last block; the others fork off randomly.
            if (ctx.randrange(20) != 0) {
                new_index->pprev = block_index.back().get();
            } else {
                new_index->pprev = block_index[ctx.randrange(block_index.size())].get();
            }
            new_index->nHeight = new_index->pprev->nHeight + 1;
            new_index->BuildSkip();
            block_index.push_back(std::move(new_index));
        }
        // Run 10000 random GetAncestor queries.
        for (int q = 0; q < 10000; ++q) {
            const CBlockIndex* block = block_index[ctx.randrange(block_index.size())].get();
            unsigned height = ctx.randrange<unsigned>(block->nHeight + 1);
            const CBlockIndex* result = block->GetAncestor(height);
            BOOST_CHECK(result == NaiveGetAncestor(block, height));
        }
        // Run 10000 random LastCommonAncestor queries.
        for (int q = 0; q < 10000; ++q) {
            const CBlockIndex* block1 = block_index[ctx.randrange(block_index.size())].get();
            const CBlockIndex* block2 = block_index[ctx.randrange(block_index.size())].get();
            const CBlockIndex* result = LastCommonAncestor(block1, block2);
            BOOST_CHECK(result == NaiveLastCommonAncestor(block1, block2));
        }
    }
}

BOOST_AUTO_TEST_CASE(sestovi_forward_boundary)
{
    const auto mainnet = CChainParams::Main();
    const auto& params = mainnet->GetConsensus();
    using namespace xnuva::consensus_pow;
    BOOST_CHECK_EQUAL(params.SegwitHeight, 32000);
    BOOST_CHECK_EQUAL(params.quantumshield_activation_height, 32000);
    BOOST_CHECK_EQUAL(params.randomx_activation_height, 32000);
    BOOST_CHECK_EQUAL(params.randomx_seed_epoch_length, 2048);
    BOOST_CHECK_EQUAL(mainnet->Bech32HRP(), "sest");
    BOOST_CHECK(!params.QuantumShieldActiveAt(31999));
    BOOST_CHECK(params.QuantumShieldActiveAt(32000));
    BOOST_CHECK(SelectPoWAlgorithm(31999, params) == PoWAlgorithm::Scrypt);
    BOOST_CHECK(!RandomXSeedHeight(31999, params));
    BOOST_CHECK(SelectPoWAlgorithm(32000, params) == PoWAlgorithm::RandomX);
    BOOST_REQUIRE(RandomXSeedHeight(32000, params));
    BOOST_CHECK_EQUAL(*RandomXSeedHeight(32000, params), 31999);
    BOOST_REQUIRE(RandomXSeedHeight(34047, params));
    BOOST_CHECK_EQUAL(*RandomXSeedHeight(34047, params), 31999);
    BOOST_REQUIRE(RandomXSeedHeight(34048, params));
    BOOST_CHECK_EQUAL(*RandomXSeedHeight(34048, params), 34047);
    BOOST_CHECK_EQUAL(params.asveru_stake_maturity, 100);
    BOOST_CHECK_EQUAL(params.asveru_last_pow_height, 1000000);
    BOOST_CHECK(mainnet->GetConsensus().hashGenesisBlock ==
        uint256{"000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee"});
    CChainParams::RegTestOptions options;
    options.activation_heights.emplace(Consensus::DEPLOYMENT_SEGWIT, 12);
    const auto historical_lab = CChainParams::RegTest(options);
    BOOST_CHECK(historical_lab->GetConsensus().QuantumShieldActiveAt(12));
    BOOST_CHECK(SelectPoWAlgorithm(12, historical_lab->GetConsensus()) == PoWAlgorithm::Scrypt);
    options.sestovi_hybrid_boundary = true;
    const auto transition_lab = CChainParams::RegTest(options);
    BOOST_CHECK(SelectPoWAlgorithm(11, transition_lab->GetConsensus()) == PoWAlgorithm::Scrypt);
    BOOST_CHECK(SelectPoWAlgorithm(12, transition_lab->GetConsensus()) == PoWAlgorithm::RandomX);
    BOOST_REQUIRE(RandomXSeedHeight(12, transition_lab->GetConsensus()));
    BOOST_CHECK_EQUAL(*RandomXSeedHeight(12, transition_lab->GetConsensus()), 11);
}

BOOST_AUTO_TEST_CASE(sestovi_candidate_history_admission)
{
    using namespace aurzola::security;
    constexpr std::string_view g{"0000000000000000000000000000000000000000000000000000000000000001"};
    constexpr std::string_view one{"0000000000000000000000000000000000000000000000000000000000000002"};
    constexpr std::string_view anchor{"0000000000000000000000000000000000000000000000000000000000000003"};
    const ChainIdentityPolicy policy{2, g, one, anchor, anchor, true};
    const std::array<uint256, 3> hashes{*uint256::FromHex(g), *uint256::FromHex(one), *uint256::FromHex(anchor)};
    const uint256 wrong{"0000000000000000000000000000000000000000000000000000000000000004"};
    std::array<CBlockIndex, 3> index{};
    for (int i = 0; i < 3; ++i) {
        index[i].nHeight = i;
        index[i].phashBlock = &hashes[i];
        index[i].nChainWork = arith_uint256{uint64_t(i + 1)};
        if (i > 0) {
            index[i].pprev = &index[i - 1];
            index[i].BuildSkip();
        }
    }
    BOOST_CHECK(MatchesKnownHistory(policy, nullptr));
    BOOST_CHECK(MatchesKnownHistory(policy, &index[0]));
    BOOST_CHECK(MatchesKnownHistory(policy, &index[1]));
    BOOST_CHECK(!CanCreateProductionBlock(policy, &index[1], false, true));
    BOOST_CHECK(MatchesKnownHistory(policy, &index[2]));
    BOOST_CHECK(CanCreateProductionBlock(policy, &index[2], false, true));
    BOOST_CHECK(!CanCreateProductionBlock(policy, &index[2], true, true));
    BOOST_CHECK(!CanCreateProductionBlock(policy, &index[2], false, false));
    index[0].phashBlock = &wrong;
    BOOST_CHECK(!MatchesKnownHistory(policy, &index[2]));
    index[0].phashBlock = &hashes[0];
    index[1].phashBlock = &wrong;
    BOOST_CHECK(!MatchesKnownHistory(policy, &index[2]));
    index[1].phashBlock = &hashes[1];
    index[2].phashBlock = &wrong;
    BOOST_CHECK(!MatchesKnownHistory(policy, &index[2]));
    index[2].phashBlock = &hashes[2];
    index[2].nChainWork = arith_uint256{2};
    BOOST_CHECK(!MatchesKnownHistory(policy, &index[2]));
    BOOST_CHECK_EQUAL(MAINNET_CHAIN_IDENTITY_POLICY.production_block_creation_enabled,
                      SESTOVI_PRODUCTION_CANDIDATE != 0);
}

BOOST_AUTO_TEST_SUITE_END()
