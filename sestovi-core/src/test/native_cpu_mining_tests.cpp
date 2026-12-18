// SPDX-License-Identifier: MIT
#include <node/cpu_mining.h>
#include <arith_uint256.h>
#include <node/miner.h>
#include <node/sestovi_stake_producer.h>
#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <chain.h>
#include <common/args.h>
#include <script/script.h>
#include <pow.h>
#include <primitives/block.h>
#include <tao/crypto/randomx.h>
#include <algorithm>
#include <array>
#include <stop_token>
#include <test/util/setup_common.h>
#include <validation.h>
#include <boost/test/unit_test.hpp>
#include <chrono>
#include <thread>
#include <vector>
using namespace std::chrono_literals;

BOOST_FIXTURE_TEST_SUITE(native_cpu_mining_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(opt_in_and_continuous_transition)
{
    const CScript script=CScript()<<OP_TRUE;
    BOOST_CHECK_THROW(node::CpuMiningSession(m_node,CScript{},1),std::runtime_error);
    BOOST_CHECK_THROW(node::CpuMiningSession(m_node,script,0),std::runtime_error);
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(),0);
    }
    // A loading node cannot start; an already-running session must wait
    // and then resume on the same validated regtest chainstate.
    auto& blockman = m_node.chainman->m_blockman;
    blockman.m_importing.store(true);
    BOOST_CHECK(!node::CpuMiningReady(m_node));
    BOOST_CHECK_THROW(node::CpuMiningSession(m_node,script,2),std::runtime_error);
    blockman.m_importing.store(false);
    BOOST_REQUIRE(node::CpuMiningReady(m_node)); // Connected pinned genesis is ready.
    node::CpuMiningSession miner(m_node,script,2);
    const auto mining_deadline=std::chrono::steady_clock::now()+300s;
    while(miner.status().accepted<1 && std::chrono::steady_clock::now()<mining_deadline) {
        BOOST_REQUIRE(miner.status().state!="Mining error");
        std::this_thread::sleep_for(100ms);
    }
    BOOST_REQUIRE_GE(miner.status().accepted,1U);
    blockman.m_importing.store(true);
    const auto wait_deadline=std::chrono::steady_clock::now()+30s;
    while(miner.status().state!="Waiting" && miner.status().state!="Mining error" &&
          std::chrono::steady_clock::now()<wait_deadline)
        std::this_thread::sleep_for(20ms);
    const auto paused = miner.status();
    std::this_thread::sleep_for(500ms);
    const auto still_paused = miner.status();
    blockman.m_importing.store(false);
    BOOST_REQUIRE_EQUAL(paused.state,"Waiting");
    BOOST_CHECK_EQUAL(still_paused.state,"Waiting");
    BOOST_CHECK_EQUAL(still_paused.accepted,paused.accepted);
    const auto target=std::max<std::uint64_t>(3,paused.accepted+1);
    const auto deadline=std::chrono::steady_clock::now()+300s;
    while(miner.status().accepted<target && std::chrono::steady_clock::now()<deadline) {
        BOOST_REQUIRE(miner.status().state!="Mining error");
        std::this_thread::sleep_for(100ms);
    }
    BOOST_REQUIRE_GE(miner.status().accepted,target);
    miner.requestStop();
    const auto stop_deadline=std::chrono::steady_clock::now()+180s;
    while(!miner.status().finished && std::chrono::steady_clock::now()<stop_deadline)
        std::this_thread::sleep_for(100ms);
    BOOST_REQUIRE(miner.status().finished);
    BOOST_CHECK(miner.status().state=="Stopped");
    int height;
    {
        LOCK(cs_main);
        height=m_node.chainman->ActiveChain().Height();
        BOOST_CHECK_GE(height,3);
    }
    std::this_thread::sleep_for(500ms);
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(m_node.chainman->ActiveChain().Height(),height);
    }
    BOOST_CHECK_EQUAL(miner.status().accepted,static_cast<std::uint64_t>(height));
    // Empty-mempool native blocks must credit the submitted reward script
    // and report their actual historical 40-coin subsidy.
    CAmount credited{0};
    {
        LOCK(cs_main);
        for (int i=1; i<=height; ++i) {
            const auto* index=m_node.chainman->ActiveChain()[i];
            BOOST_REQUIRE(index);
            CBlock block;
            BOOST_REQUIRE(blockman.ReadBlock(block,*index));
            BOOST_REQUIRE(!block.vtx.empty());
            const auto& reward=block.vtx.front()->vout.front();
            BOOST_CHECK(reward.scriptPubKey==script);
            BOOST_CHECK_EQUAL(reward.nValue,40*COIN);
            credited+=reward.nValue;
        }
    }
    BOOST_CHECK_EQUAL(miner.status().accepted_rewards,credited);
}

BOOST_AUTO_TEST_CASE(immediate_stop_and_restart)
{
    const CScript script=CScript()<<OP_TRUE;
    for (unsigned i=0;i<3;++i) {
        node::CpuMiningSession miner(m_node,script,2);
        miner.requestStop();
        const auto deadline=std::chrono::steady_clock::now()+30s;
        while(!miner.status().finished && std::chrono::steady_clock::now()<deadline)
            std::this_thread::sleep_for(20ms);
        BOOST_REQUIRE(miner.status().finished);
        BOOST_CHECK_EQUAL(miner.status().state,"Stopped");
        BOOST_CHECK_EQUAL(miner.status().hashes_per_second,0);
    }
}

// A genuine native template validity failure is fatal, not an indefinite
// retry. The reward script exceeds the maximum possible whole-block size.
BOOST_AUTO_TEST_CASE(fatal_template_error_stops_session)
{
    const std::vector<unsigned char> oversized(1'100'000, OP_TRUE);
    const CScript script(oversized.begin(), oversized.end());
    node::CpuMiningSession miner(m_node,script,1);
    const auto deadline=std::chrono::steady_clock::now()+30s;
    while(!miner.status().finished && std::chrono::steady_clock::now()<deadline)
        std::this_thread::sleep_for(20ms);
    BOOST_REQUIRE(miner.status().finished);
    BOOST_CHECK_EQUAL(miner.status().state,"Mining error");
    BOOST_CHECK_EQUAL(miner.status().accepted,0U);
    LOCK(cs_main);
    BOOST_CHECK_EQUAL(m_node.chainman->ActiveChain().Height(),0);
}

// The admission helper is positive only in the explicit local qualification
// build and only for the pinned regtest identity. Transport and IBD checks
// must fail closed even there.
BOOST_AUTO_TEST_CASE(stake_qualification_policy)
{
    auto& manager=*m_node.chainman;
    LOCK(cs_main);
    const auto* tip=manager.ActiveChain().Tip();
#if SESTOVI_LOCAL_QUALIFICATION_ONLY
    BOOST_CHECK(sestovi::producer::IsLocalQualificationStakeRegtest(manager));
    BOOST_CHECK(sestovi::producer::StakeSubmissionPolicyEnabled(manager));
    BOOST_CHECK(sestovi::producer::StakeSubmissionPolicyReady(manager,tip,false,true));
#else
    BOOST_CHECK(!sestovi::producer::IsLocalQualificationStakeRegtest(manager));
    BOOST_CHECK(!sestovi::producer::StakeSubmissionPolicyEnabled(manager));
    BOOST_CHECK(!sestovi::producer::StakeSubmissionPolicyReady(manager,tip,false,true));
#endif
    BOOST_CHECK(!sestovi::producer::StakeSubmissionPolicyReady(manager,tip,false,false));
    BOOST_CHECK(!sestovi::producer::StakeSubmissionPolicyReady(manager,tip,true,true));
    BOOST_CHECK(!sestovi::producer::StakeSubmissionPolicyReady(manager,nullptr,false,true));
}

// Isolated harder-target proof search, not a change to regtest or mainnet rules.
BOOST_AUTO_TEST_CASE(accelerated_harder_target_reference_parity)
{
    const std::array<std::byte,32> seed{};
    tao::experimental::RandomXFullHasher full(seed,1,std::stop_token{});
    tao::experimental::RandomXLightHasher light(seed);
    auto consensus=m_node.chainman->GetConsensus();
    CBlockHeader header;
    header.nVersion=1;
    header.nTime=1800000000;
    header.nBits=0x1f0fffffU; // approximately one qualifying digest in 4096
    // Synthetic hash-provider parity only. Never use this easier target for
    // chain acceptance or alter the actual Sestovi regtest PoW limit.
    consensus.powLimit=ArithToUint256(arith_uint256{}.SetCompact(header.nBits));
    constexpr uint32_t limit=65536;
    for (unsigned round=0;round<2;++round) {
        ++header.nTime;
        bool found=false;
        unsigned misses=0;
        for (uint32_t nonce=0;nonce<limit;++nonce) {
            header.nNonce=nonce;
            const auto digest=full.HashHeader(header);
            if (!CheckProofOfWork(digest,header.nBits,consensus)) {
                ++misses;
                continue;
            }
            const auto reference=light.HashHeader(header);
            BOOST_REQUIRE(reference==digest);
            BOOST_REQUIRE(CheckProofOfWork(reference,header.nBits,consensus));
            found=true;
            break;
        }
        BOOST_TEST_MESSAGE("Harder target round " << round << ": " << misses << " non-qualifying hashes");
        BOOST_REQUIRE(found);
    }
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_FIXTURE_TEST_SUITE(native_mainnet_mining_gate_tests, TestingSetup)
BOOST_AUTO_TEST_CASE(unready_template_has_distinct_retryable_error)
{
    node::BlockAssembler::Options options;
    options.has_mining_peer=[] { return false; };
    node::BlockAssembler assembler{m_node.chainman->ActiveChainstate(), m_node.mempool.get(), options};
    BOOST_CHECK_THROW(assembler.CreateNewBlock(), node::BlockTemplateNotReady);
}
BOOST_AUTO_TEST_CASE(default_disabled_and_unsynchronised_rejected)
{
    const CScript script=CScript()<<OP_TRUE;
    BOOST_CHECK(!node::CpuMiningReady(m_node));
    BOOST_CHECK(!sestovi::producer::StakeSubmissionPolicyEnabled(*m_node.chainman));
    BOOST_CHECK_THROW(node::CpuMiningSession(m_node,script,2),std::runtime_error);
    m_node.args->ForceSetArg("-enablemainnetmining","1");
    BOOST_CHECK(!node::CpuMiningReady(m_node));
    BOOST_CHECK_THROW(node::CpuMiningSession(m_node,script,2),std::runtime_error);
    m_node.args->ForceSetArg("-sestoviproductioncandidate","1");
    BOOST_CHECK(!node::CpuMiningReady(m_node)); // opt-in without a real peer or anchor
    BOOST_CHECK_EQUAL(sestovi::producer::StakeSubmissionPolicyEnabled(*m_node.chainman, true),
                      SESTOVI_PRODUCTION_CANDIDATE != 0);
    LOCK(cs_main);
    BOOST_CHECK(!sestovi::producer::StakeSubmissionPolicyReady(*m_node.chainman,
        m_node.chainman->ActiveTip(), false, true, true));
}
BOOST_AUTO_TEST_SUITE_END()
