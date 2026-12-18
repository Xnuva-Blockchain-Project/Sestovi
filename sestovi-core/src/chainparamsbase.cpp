// Sestovi (historical Zeus) network defaults.
// UNTESTED / DO NOT RELEASE.

#include <bitcoin-build-config.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <util/chaintype.h>

#include <cassert>
#include <memory>
#include <stdexcept>

void SetupChainParamsBaseOptions(ArgsManager& argsman)
{
    argsman.AddArg("-chain=<chain>",
                   "Select Sestovi main, test or isolated regtest chain.",
                   ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-sestovishieldregtestheight=<height>",
                   "Explicit isolated regtest Shield/SegWit activation height (1..999); rejected on main/test.",
                   ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
#if SESTOVI_LOCAL_QUALIFICATION_ONLY
    argsman.AddArg("-sestovihybridregtestheight=<height>",
                   "Explicit isolated regtest common Shield/SegWit/RandomX activation height (1..999); cannot be combined with the Shield-only option.",
                   ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
#endif
}

static std::unique_ptr<CBaseChainParams> globalChainBaseParams;

const CBaseChainParams& BaseParams()
{
    assert(globalChainBaseParams);
    return *globalChainBaseParams;
}

std::unique_ptr<CBaseChainParams> CreateBaseChainParams(const ChainType chain)
{
    if (chain == ChainType::MAIN) {
        return std::make_unique<CBaseChainParams>("", 22395);
    }
    if (chain == ChainType::TESTNET) {
        return std::make_unique<CBaseChainParams>("testnet", 32395);
    }
    if (chain == ChainType::REGTEST) {
        return std::make_unique<CBaseChainParams>("regtest", 35715);
    }
    throw std::runtime_error("Unsupported Sestovi network");
}

void SelectBaseParams(const ChainType chain)
{
    globalChainBaseParams = CreateBaseChainParams(chain);
    gArgs.SelectConfigNetwork(ChainTypeToString(chain));
}
