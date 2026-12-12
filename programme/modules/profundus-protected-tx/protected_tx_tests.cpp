// SPDX-License-Identifier: MIT
#include "protected_tx.hpp"
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>

using namespace profundus::tx;
namespace {
void require(bool ok, const char* label) {
    if (!ok) { std::cerr << label << '\n'; std::exit(1); }
}
std::string hex(const Digest& d) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (auto b : d) { out += digits[b>>4]; out += digits[b&15]; }
    return out;
}
}
int main() {
    Digest chain{}, txid1{}, txid2{}, key{};
    for (std::size_t i=0; i<chain.size(); ++i) chain[i]=static_cast<std::uint8_t>(i);
    txid1.fill(2); txid2.fill(3); key.fill(4);
    std::vector<std::uint8_t> pq(1952,5), classical_sig(64,6), pq_sig(3309,7);
    Digest program{};
    require(key_commitment(key,pq,program)==Result::ok, "key commitment");
    // Fixed digest fixtures calculated independently with Python hashlib
    // from the D3 documented byte serialization.
    require(hex(program)=="44a128ae43082dc8255ae0cef94e72dde257ae264ae64b272fe775c3d64dfb7c","key vector");
    auto raw=encode_witness({key,pq,classical_sig,pq_sig});
    require(raw && raw->size()==WITNESS_BYTES, "witness size");
    require(parse_witness(*raw).has_value(), "parse");
    require(matches_output(program,*raw)==Result::ok, "key binding");
    (*raw)[2]^=1;
    require(matches_output(program,*raw)==Result::mismatch, "wrong key");
    (*raw)[2]^=1;
    (*raw)[34]=0xfe;
    require(!parse_witness(*raw), "noncanonical prefix");
    (*raw)[34]=0xfd;
    raw->push_back(0);
    require(!parse_witness(*raw), "suffix");
    raw->pop_back(); raw->pop_back();
    require(!parse_witness(*raw), "truncation");
    const std::array<std::uint8_t,1> s1{0x51},s2{0x52},s3{0x53};
    std::array inputs{Prevout{txid1,1,1000,s1,0xfffffffe},
                      Prevout{txid2,0,2000,s2,1}};
    std::array outputs{Output{2900,s3}};
    Digest tx{}, spend{}, changed{};
    require(transaction_commitment(chain,2,inputs,outputs,0,tx)==Result::ok,"tx commitment");
    require(hex(tx)=="5f6bbf08afcb5619867102591b8adf20001fe3bc4ff04162c5a4102863bb1910","tx vector");
    require(spending_commitment(tx,1,2,spend)==Result::ok,"input commitment");
    require(hex(spend)=="78fa2a6748ebae4044de6ced1fbd5dee8ce1484425b29bae2bb6a2f0862266cb","input vector");
    require(spending_commitment(tx,0,2,changed)==Result::ok && changed!=spend,"input index");
    require(spending_commitment(tx,2,2,changed)==Result::malformed,"bad input index");
    outputs[0].amount--;
    require(transaction_commitment(chain,2,inputs,outputs,0,changed)==Result::ok && changed!=tx,"output binding");
    outputs[0].amount++;
    inputs[0].amount--;
    require(transaction_commitment(chain,2,inputs,outputs,0,changed)==Result::ok && changed!=tx,"prevout amount");
    std::vector<std::uint8_t> oversized(MAX_SCRIPT+1);
    outputs[0].script=oversized;
    require(transaction_commitment(chain,2,inputs,outputs,0,changed)==Result::malformed,"script bound");
    oversized.resize(MAX_SCRIPT);
    std::vector<Output> many(110,Output{0,oversized});
    require(transaction_commitment(chain,2,inputs,many,0,changed)==Result::malformed,"preimage bound");
    constexpr auto max=std::numeric_limits<std::uint64_t>::max();
    require(charge(0,4,3,12)==12,"exact budget");
    require(!charge(12,1,3,12),"over budget");
    require(!charge(0,2,max,max),"overflow");
    require(charge(0,1,max,max)==max,"maximum charge");
    require(!charge(0,1,0,12),"zero cost");
}
