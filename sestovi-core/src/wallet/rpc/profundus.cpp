// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <core_io.h>
#include <key_io.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <univalue.h>
#include <util/translation.h>
#include <wallet/context.h>
#include <wallet/profundus_records.h>
#include <util/strencodings.h>
#include <algorithm>
#include <wallet/receive.h>
#include <wallet/rpc/util.h>
#include <wallet/rpc/profundus.h>
#include <interfaces/chain.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>

#include <optional>
#include <limits>
#include <string_view>


// Native Shield wallet RPCs are registered only by a local node.
namespace wallet {
namespace {
ChainstateManager& ShieldChain(CWallet& wallet)
{
    auto* manager = wallet.HaveChain() ? wallet.chain().localChainstateManager() : nullptr;
    if (!manager) throw JSONRPCError(RPC_WALLET_ERROR, "Quantum Shield requires a connected native wallet and local chainstate");
    return *manager;
}
profundus::tx::Digest ShieldCommitment(const UniValue& param)
{
    auto bytes = ParseHexV(param, "commitment");
    if (bytes.size() != 32) throw JSONRPCError(RPC_INVALID_PARAMETER, "Expected a 32-byte protected commitment");
    profundus::tx::Digest result{};
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}
CMutableTransaction ShieldUnsigned(const UniValue& param)
{
    CMutableTransaction tx;
    if (!DecodeHexTx(tx, param.get_str()) || tx.vin.empty())
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "Invalid unsigned transaction");
    return tx;
}
}

static RPCHelpMan getquantumshieldaddress()
{
    return RPCHelpMan{"getquantumshieldaddress",
        "Create a native protected receiving address after consensus activation. Requires an encrypted unlocked wallet, a synchronized local chain, and a successful fresh wallet backup.\n",
        {
            {"backup_destination", RPCArg::Type::STR, RPCArg::Optional::NO, "Wallet backup file destination on this node"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR, "address", "Native v2 protected receiving address"},
            {RPCResult::Type::STR_HEX, "commitment", "Protected key commitment"},
        }},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            wallet->BlockUntilSyncedToCurrentChain();
            auto& manager = ShieldChain(*wallet);
            auto pair = profundus::wallet_native::CreateCustodyRecord(manager, *wallet);
            if (!pair) throw JSONRPCError(RPC_WALLET_ERROR, "Protected receiving unavailable: activation, sync, encryption, unlock or key custody prerequisite failed");
            CTxDestination dest = WitnessUnknown(2, std::vector<unsigned char>(pair->commitment.begin(), pair->commitment.end()));
            const auto address=EncodeDestination(dest);
            if (address.empty() || DecodeDestination(address)!=dest)
                throw JSONRPCError(RPC_WALLET_ERROR, "Protected address encoding failed");
            // Do not publish or list an independently generated key until a fresh backup succeeds.
            if (!wallet->BackupWallet(request.params[0].get_str()))
                throw JSONRPCError(RPC_WALLET_ERROR, "Fresh wallet backup failed; no protected receiving address returned");
            if (!wallet->SetAddressBook(dest, "", AddressPurpose::RECEIVE))
                throw JSONRPCError(RPC_WALLET_ERROR, "Could not register protected address");
            UniValue result(UniValue::VOBJ);
            result.pushKV("address", address);
            result.pushKV("commitment", HexStr(pair->commitment));
            return result;
        }
    };
}

static RPCHelpMan previewquantumshieldspend()
{
    return RPCHelpMan{"previewquantumshieldspend",
        "Preview an unsigned transaction spending confirmed native protected inputs belonging to one commitment. Does not sign or broadcast.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Unsigned raw transaction"},
            {"commitment", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Protected key commitment"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "approval", "Digest binding the transaction and authenticated prevouts"},
            {RPCResult::Type::STR_HEX, "tip", "Active chain tip bound to the approval"},
            {RPCResult::Type::STR_AMOUNT, "fee", "Transaction fee"},
        }},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            wallet->BlockUntilSyncedToCurrentChain();
            const CTransaction tx(ShieldUnsigned(request.params[0]));
            const auto commitment = ShieldCommitment(request.params[1]);
            const auto preview = profundus::wallet_native::PreviewProtectedSpend(ShieldChain(*wallet), *wallet, tx, commitment);
            if (!preview) throw JSONRPCError(RPC_WALLET_ERROR, "Protected spend preview rejected");
            UniValue result(UniValue::VOBJ);
            result.pushKV("approval", HexStr(preview->transaction_digest));
            result.pushKV("tip", preview->tip.GetHex());
            result.pushKV("fee", ValueFromAmount(preview->fee));
            return result;
        }
    };
}

static RPCHelpMan submitquantumshieldspend()
{
    return RPCHelpMan{"submitquantumshieldspend",
        "Sign and submit an explicitly approved protected transaction to native mempool validation. A changed tip or transaction requires a new preview.\n",
        {
            {"hexstring", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The exact approved unsigned transaction"},
            {"commitment", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Protected key commitment"},
            {"approval", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Digest from previewquantumshieldspend"},
            {"tip", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Tip from previewquantumshieldspend"},
            {"maxfee", RPCArg::Type::AMOUNT, RPCArg::Optional::NO, "Maximum approved total transaction fee"},
        },
        RPCResult{RPCResult::Type::STR_HEX, "", "Accepted transaction ID"},
        RPCExamples{""},
        [](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            auto wallet = GetWalletForJSONRPCRequest(request);
            if (!wallet) return UniValue::VNULL;
            wallet->BlockUntilSyncedToCurrentChain();
            auto& manager = ShieldChain(*wallet);
            const CTransaction tx(ShieldUnsigned(request.params[0]));
            const auto commitment = ShieldCommitment(request.params[1]);
            const auto approved = profundus::wallet_native::PreviewProtectedSpend(manager, *wallet, tx, commitment);
            const CAmount maxfee = AmountFromValue(request.params[4]);
            if (!approved || HexStr(approved->transaction_digest) != request.params[2].get_str() ||
                approved->tip != ParseHashV(request.params[3], "tip") || approved->fee > maxfee)
                throw JSONRPCError(RPC_WALLET_ERROR, "Protected spend approval no longer matches; obtain a new preview");
            auto signed_tx = profundus::wallet_native::SignProtectedSpend(manager, *wallet, tx, *approved, maxfee);
            if (!signed_tx) throw JSONRPCError(RPC_WALLET_ERROR, "Protected spend signing rejected");
            auto transaction = MakeTransactionRef(std::move(*signed_tx));
            std::string error;
            if (!wallet->chain().isReadyToBroadcast() ||
                !wallet->chain().broadcastTransaction(transaction, maxfee, node::TxBroadcast::MEMPOOL_AND_BROADCAST_TO_ALL, error))
                throw JSONRPCError(RPC_WALLET_ERROR, "Protected spend not accepted: " + error);
            return transaction->GetHash().GetHex();
        }
    };
}

std::span<const CRPCCommand> GetProfundusWalletRPCCommands()
{
    static const CRPCCommand commands[]{
        {"wallet", &getquantumshieldaddress},
        {"wallet", &previewquantumshieldspend},
        {"wallet", &submitquantumshieldspend},
    };
    return commands;
}
} // namespace wallet
