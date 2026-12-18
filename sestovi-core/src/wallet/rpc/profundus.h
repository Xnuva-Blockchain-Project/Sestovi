// SPDX-License-Identifier: MIT
#ifndef XNUVA_WALLET_RPC_PROFUNDUS_H
#define XNUVA_WALLET_RPC_PROFUNDUS_H

#include <span.h>
class CRPCCommand;

namespace wallet {
std::span<const CRPCCommand> GetProfundusWalletRPCCommands();
}
#endif
