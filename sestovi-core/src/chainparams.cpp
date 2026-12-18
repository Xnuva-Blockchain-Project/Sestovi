// TAO Revival Bitcoin Core 31.1 migration draft.
// UNTESTED / DO NOT RELEASE.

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
    if (shield_height && chain != ChainType::REGTEST)
        throw std::invalid_argument("Sestovi Shield qualification override requires regtest");
    if (chain == ChainType::MAIN) return CChainParams::Main();
    if (chain == ChainType::REGTEST) {
        CChainParams::RegTestOptions options;
        if (shield_height) {
            int height{};
            const auto result = std::from_chars(shield_height->data(), shield_height->data() + shield_height->size(), height);
            if (result.ec != std::errc{} || result.ptr != shield_height->data() + shield_height->size() ||
                height <= 0 || height >= 1000)
                throw std::invalid_argument("Invalid Sestovi regtest Shield activation height");
            options.activation_heights.emplace(Consensus::DEPLOYMENT_SEGWIT, height);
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
