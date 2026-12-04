// SPDX-License-Identifier: MIT
#ifndef SESTOVI_POS_SHARED_H
#define SESTOVI_POS_SHARED_H
#include "arith_uint256.h"
#include "hash.h"
#include "../modules/pos/include/xnuva/pos/legacy.h"
#include "../modules/pos/include/xnuva/pos/target.h"
namespace sestovi_pos {
inline xnuva::pos::HashBytes bytes(const uint256& value) {
    xnuva::pos::HashBytes out{};
    std::copy(value.begin(),value.end(),out.begin());
    return out;
}
template<class Preimage>
uint256 hash_preimage(const Preimage& data) {
    CHashWriter writer(SER_GETHASH,0);
    writer.write(reinterpret_cast<const char*>(data.data()),data.size());
    return writer.GetHash();
}
inline uint256 modifier_hash(const uint256& kernel,const uint256& previous) {
    return hash_preimage(xnuva::pos::legacy_modifier_preimage(bytes(kernel),bytes(previous)));
}
inline uint256 kernel_hash(const uint256& modifier,uint32_t source,const uint256& tx,uint32_t index,uint32_t candidate) {
    return hash_preimage(xnuva::pos::legacy_kernel_preimage(bytes(modifier),source,bytes(tx),index,candidate));
}
}
#endif
