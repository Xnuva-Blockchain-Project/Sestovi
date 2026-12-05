// SPDX-License-Identifier: MIT
// Historical Hopium CheckBlockSignature and Solver at
// 3362dbe5bb13a0e0049dcec3cc2a38f4a09afddb.
// Native consumer; requires native build and historical replay.
#pragma once
#include <primitives/block.h>
#include <pubkey.h>
#include <script/script.h>
#include <vector>

namespace asveru::consensus {
inline bool check_block_signature(const CBlock& block)
{
    if (block.vtx.empty() || !block.vtx[0] ||
        (block.vtx.size()>1 && !block.vtx[1])) return false;
    if (!block.IsProofOfStake()) return block.vchBlockSig.empty();
    if (block.vchBlockSig.empty()) return false;

    const auto& script=block.vtx[1]->vout[1].scriptPubKey;
    auto pc=script.begin();
    opcodetype opcode;
    std::vector<unsigned char> key;
    if (!script.GetOp(pc,opcode,key)) return false;

    if (opcode==OP_RETURN) {
        // Historical Solver requires the entire suffix to be push-only.
        if (!script.IsPushOnly(pc) || !script.GetOp(pc,opcode,key)) return false;
        const bool compressed=key.size()==33 && (key[0]==2 || key[0]==3);
        const bool uncompressed=key.size()==65 && key[0]==4;
        if (!compressed && !uncompressed) return false;
    } else {
        // Historical Solver accepts non-minimal pushes in P2PK, unlike
        // some modern policy matchers. Do not substitute the modern Solver.
        if (key.size()<33 || key.size()>65) return false;
        if (!script.GetOp(pc,opcode) || opcode!=OP_CHECKSIG || pc!=script.end()) return false;
    }
    const CPubKey pubkey(key.begin(),key.end());
    return pubkey.Verify(block.GetHash(),block.vchBlockSig);
}
} // namespace asveru::consensus
