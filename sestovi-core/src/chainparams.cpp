// TAO Revival Bitcoin Core 31.1 migration draft.
// UNTESTED / DO NOT RELEASE.

#include <bitcoin-build-config.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <util/chaintype.h>

#include <cassert>
#include <charconv>
#include <memory>
#include <stdexcept>

static std::unique_ptr<const CChainParams> globalChainParams;

const CChainParams& Params()
{
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const ChainType chain)
{
    const auto shield_height = args.GetArg("-sestovishieldregtestheight");
    const auto hybrid_height = args.GetArg("-sestovihybridregtestheight");
    if (shield_height && chain != ChainType::REGTEST)
        throw std::invalid_argument("Sestovi Shield qualification override requires regtest");
    if (hybrid_height && (!SESTOVI_LOCAL_QUALIFICATION_ONLY || chain != ChainType::REGTEST || shield_height))
        throw std::invalid_argument("Sestovi hybrid transition override requires the isolated regtest profile and no separate Shield override");
    if (chain == ChainType::MAIN) return CChainParams::Main();
    if (chain == ChainType::REGTEST) {
        CChainParams::RegTestOptions options;
        const auto test_height = hybrid_height ? hybrid_height : shield_height;
        if (test_height) {
            int height{};
            const auto result = std::from_chars(test_height->data(), test_height->data() + test_height->size(), height);
            if (result.ec != std::errc{} || result.ptr != test_height->data() + test_height->size() ||
                height <= 0 || height >= 1000)
                throw std::invalid_argument("Invalid Sestovi regtest activation height");
            options.activation_heights.emplace(Consensus::DEPLOYMENT_SEGWIT, height);
            options.sestovi_hybrid_boundary = hybrid_height.has_value();
        }
        return CChainParams::RegTest(options);
    }
    if (chain == ChainType::TESTNET) return CChainParams::TestNet();
    throw std::runtime_error("Unsupported Sestovi network");
}

void SelectParams(const ChainType chain)
{
    SelectBaseParams(chain);
    globalChainParams = CreateChainParams(gArgs, chain);
}
