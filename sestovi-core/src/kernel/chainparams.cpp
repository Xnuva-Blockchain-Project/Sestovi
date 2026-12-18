// Copyright (c) 2009-present The Bitcoin Core developers
// Copyright (c) 2017-present The TaoCoin developers
// TAO Revival migration draft: UNTESTED / DO NOT RELEASE.

#include <kernel/chainparams.h>

#include <consensus/amount.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <primitives/block.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <limits>
#include <memory>
#include <ranges>
#include <stdexcept>
#include <vector>

namespace {

// Historical Sestovi genesis. Tx timestamp is part of the version-1 txid.
// The zero-valued, empty output is deliberate: do not install a reward script.
static CBlock CreateSestoviGenesisBlock(uint32_t bits, uint32_t nonce)
{
    constexpr uint32_t time = 1738936389;
    const char* stamp = "The Telegraph 06 02 2025 Britain is inexorably heading for bankruptcy";
    CMutableTransaction tx;
    tx.version = 1;
    tx.nTime = time;
    tx.vin.resize(1);
    tx.vout.resize(1);
    tx.vin[0].scriptSig = CScript() << 0 << CScriptNum(42)
        << std::vector<unsigned char>(
            reinterpret_cast<const unsigned char*>(stamp),
            reinterpret_cast<const unsigned char*>(stamp) + std::strlen(stamp));
    tx.vout[0].nValue = 0;
    tx.vout[0].scriptPubKey.clear();
    CBlock genesis;
    genesis.nVersion = 1;
    genesis.nTime = time;
    genesis.nBits = bits;
    genesis.nNonce = nonce;
    genesis.hashPrevBlock.SetNull();
    genesis.vtx.push_back(MakeTransactionRef(std::move(tx)));
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    if (genesis.hashMerkleRoot != uint256{"f4dec70165441cbaef0a157c82321b594277f0c080021f5d5edf954dec3012b7"})
        throw std::runtime_error("Sestovi genesis Merkle mismatch");
    return genesis;
}

static void DisableAllVersionBits(Consensus::Params& consensus)
{
    for (auto& deployment : consensus.vDeployments) {
        deployment.nStartTime = Consensus::BIP9Deployment::NEVER_ACTIVE;
        deployment.nTimeout = Consensus::BIP9Deployment::NO_TIMEOUT;
        deployment.min_activation_height = 0;
        deployment.threshold = 0;
        deployment.period = 0;
    }
}

// Owner-selected forward boundary. Consensus is identical across build
// profiles; runtime permissions and qualification are independent of these rules.
constexpr int SESTOVI_MAINNET_ACTIVATION_HEIGHT{32000};
constexpr int SESTOVI_RANDOMX_EPOCH_LENGTH{2048};


class CSestoviParams final : public CChainParams
{
public:
    explicit CSestoviParams(ChainType chain, int shield_test_height = std::numeric_limits<int>::max(),
                            bool test_hybrid_boundary = false)
    {
        const bool main = chain == ChainType::MAIN;
        const bool reg = chain == ChainType::REGTEST;
        if (!main && !reg && chain != ChainType::TESTNET)
            throw std::runtime_error("Unsupported Sestovi chain type");
        m_chain_type = chain;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();

        // Existing Bitcoin-style subsidy and buried script consumers must
        // be replaced/audited, not mistaken for Hopium monetary policy.
        consensus.nSubsidyHalvingInterval = main ? 210000 : 150;
        consensus.nRecoveryActivationHeight = -1; // Europa-only rule is inapplicable.
        consensus.BIP34Height = std::numeric_limits<int>::max();
        consensus.BIP34Hash.SetNull();
        consensus.BIP65Height = std::numeric_limits<int>::max();
        consensus.BIP66Height = std::numeric_limits<int>::max();
        consensus.CSVHeight = std::numeric_limits<int>::max();
        consensus.SegwitHeight = main ? SESTOVI_MAINNET_ACTIVATION_HEIGHT : std::numeric_limits<int>::max();
        if (main) consensus.quantumshield_activation_height = SESTOVI_MAINNET_ACTIVATION_HEIGHT;
        // Explicit regtest-only qualification, never a production activation override.
        if (shield_test_height != std::numeric_limits<int>::max()) {
            if (!reg || shield_test_height <= 0 || shield_test_height >= 1000)
                throw std::invalid_argument("Sestovi Shield test height must be on isolated regtest, 1..999");
            consensus.SegwitHeight = shield_test_height;
            consensus.quantumshield_activation_height = shield_test_height;
        }
        consensus.MinBIP9WarningHeight = std::numeric_limits<int>::max();
        DisableAllVersionBits(consensus);
        // Owner-selected common forward boundary. The standard 2048-block
        // seed epoch is proposed for Sestovi; the first seed is block 31999.
        if (test_hybrid_boundary &&
            (!reg || shield_test_height <= 0 || shield_test_height >= 1000))
            throw std::invalid_argument("Sestovi hybrid boundary test requires explicit isolated regtest height");
        consensus.randomx_activation_height = main ? SESTOVI_MAINNET_ACTIVATION_HEIGHT :
            test_hybrid_boundary ? shield_test_height : -1;
        consensus.randomx_seed_epoch_length = (main || test_hybrid_boundary) ? SESTOVI_RANDOMX_EPOCH_LENGTH : 0;

        consensus.powLimit = main
            ? uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}
            : uint256{"0000ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.nPowTargetTimespan = 3600;
        consensus.nPowTargetSpacing = 300;
        // Historical Hopium per-network hybrid policy, not Aurzola's retarget.
        consensus.asveru_pos_limit = uint256{"00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"};
        consensus.asveru_pos_limit_v2 = consensus.asveru_pos_limit;
        consensus.asveru_spacing_v1 = reg ? 64 : 300;
        consensus.asveru_negative_fix_time = 1738936389;
        consensus.asveru_protocol_v2_time = 1738936390;
        consensus.asveru_protocol_v3_time = 1738936391;
        consensus.asveru_stake_timestamp_mask = 15;
        consensus.asveru_protocol_v3_1_time = (!main && !reg) ? 1738936392LL : 4102437600LL;
        consensus.asveru_stake_maturity = main ? 100 : 10;
        consensus.asveru_max_reorganization_depth = reg ? 50 : 500;
        consensus.asveru_last_pow_height = main ? 1000000 : reg ? 1000 : 0x7fffffff;
        consensus.asveru_no_pos_retarget = reg;
        consensus.fPowAllowMinDifficultyBlocks = !main;
        consensus.fPowNoRetargeting = reg;
        consensus.enforce_BIP94 = false;
        consensus.nMinimumChainWork = main
            ? uint256{"0000000000000000000000000000000000000000000000000000000000100001"}
            : reg ? uint256{} : uint256{"0000000000000000000000000000000000000000000000302f630a91c2ec0230"};
        consensus.defaultAssumeValid.SetNull();

        if (main) {
            pchMessageStart = {0x75,0x80,0x3c,0xc0};
            nDefaultPort = 22396;
        } else if (reg) {
            pchMessageStart = {0x75,0x80,0x3c,0x06};
            nDefaultPort = 35714;
        } else {
            pchMessageStart = {0xf1,0xf4,0x5a,0x63};
            nDefaultPort = 32396;
        }
        nPruneAfterHeight = main || reg ? 100000 : 1000;
        m_assumed_blockchain_size = 1;
        m_assumed_chain_state_size = 1;
        genesis = CreateSestoviGenesisBlock(main ? 0x1e0fffffU : 0x1f00ffffU,
                                          main ? 955918U : 53947U);
        consensus.hashGenesisBlock = genesis.GetHash();
        const uint256 expected = main
            ? uint256{"000007a830306520fa2efc02258706ec6bac5514f6396b9313df676ac498e8ee"}
            : uint256{"00000197072768a59596da0ad6579421bc820ad3a2a8056647705812f3bb4fb0"};
        if (consensus.hashGenesisBlock != expected)
            throw std::runtime_error("Sestovi genesis identity mismatch");
        if (!CheckProofOfWork(genesis.GetPoWHash(), genesis.nBits, consensus))
            throw std::runtime_error("Sestovi genesis Scrypt target mismatch");

        // No inherited Europa bootstrap addresses. Import Hopium seeds separately.
        vSeeds.clear();
        vFixedSeeds.clear();
        base58Prefixes[PUBKEY_ADDRESS] = {80};
        base58Prefixes[SCRIPT_ADDRESS] = {81};
        // Existing shared encoder uses SCRIPT_ADDRESS2 for P2SH.
        base58Prefixes[SCRIPT_ADDRESS2] = {81};
        base58Prefixes[SECRET_KEY] = {static_cast<unsigned char>(main || reg ? 208 : 239)};
        if (main || reg) {
            base58Prefixes[EXT_PUBLIC_KEY] = {0x04,0x88,0xB2,0x1E};
            base58Prefixes[EXT_SECRET_KEY] = {0x04,0x88,0xAD,0xE4};
        } else {
            base58Prefixes[EXT_PUBLIC_KEY] = {0x04,0x35,0x87,0xCF};
            base58Prefixes[EXT_SECRET_KEY] = {0x04,0x35,0x83,0x94};
        }
        // Preserve Zeus CashAddr and Base58. The proposed new native mainnet
        // witness/Shield namespace is distinct from both legacy and regtest.
        bech32_hrp = main ? "sest" : reg && consensus.QuantumShieldActiveAt(shield_test_height) ? "sezqrt" : "";
        m_hopium_cashaddr_prefix = main ? "zeus" : reg ? "zusreg" : "zustest";
        fDefaultConsistencyChecks = reg;
        m_is_mockable_chain = reg;
        m_assumeutxo_data.clear();
        chainTxData = {1738936389,1,0.0};
        m_headers_sync_params = {.commitment_period=673,.redownload_buffer_size=14460};
    }
};

} // namespace

std::unique_ptr<const CChainParams> CChainParams::Main()
{
    return std::make_unique<const CSestoviParams>(ChainType::MAIN);
}

std::unique_ptr<const CChainParams> CChainParams::TestNet()
{
    return std::make_unique<const CSestoviParams>(ChainType::TESTNET);
}

std::unique_ptr<const CChainParams> CChainParams::TestNet4()
{
    throw std::runtime_error("Bitcoin testnet4 is not a TAO Revival network");
}

std::unique_ptr<const CChainParams> CChainParams::SigNet(const SigNetOptions&)
{
    throw std::runtime_error("Signet is not a TAO Revival network");
}

std::unique_ptr<const CChainParams> CChainParams::RegTest(const RegTestOptions& options)
{
    const auto it = options.activation_heights.find(Consensus::DEPLOYMENT_SEGWIT);
    const int height = it == options.activation_heights.end() ?
        std::numeric_limits<int>::max() : it->second;
    return std::make_unique<const CSestoviParams>(ChainType::REGTEST, height, options.sestovi_hybrid_boundary);
}

std::vector<int> CChainParams::GetAvailableSnapshotHeights() const
{
    std::vector<int> heights;
    heights.reserve(m_assumeutxo_data.size());

    for (const auto& entry : m_assumeutxo_data) {
        heights.push_back(entry.height);
    }

    return heights;
}

std::optional<ChainType> GetNetworkForMagic(const MessageStartChars& message)
{
    const auto mainnet = CChainParams::Main()->MessageStart();
    if (std::ranges::equal(message, mainnet)) return ChainType::MAIN;
    const auto testnet = CChainParams::TestNet()->MessageStart();
    if (std::ranges::equal(message, testnet)) return ChainType::TESTNET;
    const auto regtest = CChainParams::RegTest({})->MessageStart();
    if (std::ranges::equal(message, regtest)) return ChainType::REGTEST;
    return std::nullopt;
}
