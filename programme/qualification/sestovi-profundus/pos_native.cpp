// SPDX-License-Identifier: MIT
#include "pos_shared.h"
#include <iostream>
#include <limits>
#include <cstdlib>
#define CHECK(x) do { if (!(x)) { std::cerr << "failed: " << #x << '\n'; return EXIT_FAILURE; } } while(false)
int main() {
    using namespace xnuva::pos;
    uint32_t state=0x17389363u;
    auto next=[&]() -> uint32_t { state=state*1664525u+1013904223u; return state; };
    for(unsigned n=0;n<4096;++n) {
        uint256 a,b;
        for(unsigned i=0;i<32;++i) {a.begin()[i]=static_cast<unsigned char>(next()>>24); b.begin()[i]=static_cast<unsigned char>(next()>>24);}
        uint32_t source=next(), index=next(), candidate=next();
        CHashWriter old_modifier(SER_GETHASH,0);
        old_modifier << a << b;
        CHECK(sestovi_pos::modifier_hash(a,b)==old_modifier.GetHash());
        CHashWriter old_kernel(SER_GETHASH,0);
        old_kernel << a << source << b << index << candidate;
        CHECK(sestovi_pos::kernel_hash(a,source,b,index,candidate)==old_kernel.GetHash());
        uint32_t bits=next();
        int64_t amount=static_cast<int64_t>(next())-2147483648LL;
        arith_uint256 old,actual;
        old.SetCompact(bits);
        old*=arith_uint256(static_cast<uint64_t>(amount));
        CHECK(legacy_weighted_target(bits,amount,actual)==(amount!=0));
        if(amount!=0) {
            CHECK(old==actual);
            CHECK(legacy_target_accepts(UintToArith256(a),actual)==!(UintToArith256(a)>old));
            CHECK(legacy_target_accepts(actual,actual));
        }
        for(bool v2 : {false,true}) {
            uint32_t mask=15;
            CHECK(legacy_timestamp(source,candidate,v2,mask)==(source==candidate && (!v2 || !(candidate&mask))));
            CHECK(legacy_timestamp(candidate,candidate,v2,mask)==(!v2 || !(candidate&mask)));
        }
    }
    arith_uint256 out;
    CHECK(!legacy_weighted_target(0x03012345,0,out));
    CHECK(legacy_weighted_target(0x21008000,2,out));
    CHECK(out==0);
    CHECK(legacy_mature(99,0,100));
    CHECK(!legacy_mature(98,0,100));
    std::cout << "PASS: 4096 native compatibility vectors and boundary checks\n";
    return EXIT_SUCCESS;
}
