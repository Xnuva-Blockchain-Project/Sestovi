// SPDX-License-Identifier: MIT
#include "validation.hpp"
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <cstdlib>
#include <iostream>
#include <memory>

using namespace profundus;
using validation::Result;
namespace {
void require(bool condition, const char* label) {
    if (!condition) { std::cerr << label << '\n'; std::exit(1); }
}
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Ctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
Key generate() {
    Ctx gen(EVP_PKEY_CTX_new_from_name(nullptr,"ML-DSA-65","provider=default"),EVP_PKEY_CTX_free);
    require(gen && EVP_PKEY_keygen_init(gen.get())==1,"keygen init");
    EVP_PKEY* raw=nullptr;
    const int rc=EVP_PKEY_generate(gen.get(),&raw);
    Key key(raw,EVP_PKEY_free);
    require(rc==1 && bool(key),"keygen");
    return key;
}
std::array<std::uint8_t,pq::SIGNATURE_BYTES> sign(const Key& key, tx::Bytes msg) {
    Md ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    require(ctx && EVP_DigestSignInit_ex(ctx.get(),nullptr,nullptr,nullptr,
        "provider=default",key.get(),nullptr)==1,"sign init");
    std::array<std::uint8_t,pq::SIGNATURE_BYTES> sig{};
    std::size_t n=sig.size();
    require(EVP_DigestSign(ctx.get(),sig.data(),&n,msg.data(),msg.size())==1 &&
        n==sig.size(),"PQ sign");
    return sig;
}
}
int main() {
    // Disposable public test secret; no actual network funds.
    std::array<std::uint8_t,32> secret{}; secret.back()=1;
    std::unique_ptr<secp256k1_context,decltype(&secp256k1_context_destroy)>
        ctx(secp256k1_context_create(SECP256K1_CONTEXT_NONE),secp256k1_context_destroy);
    require(bool(ctx),"context");
    secp256k1_keypair pair;
    secp256k1_xonly_pubkey pub;
    tx::Digest classical_key{};
    require(secp256k1_keypair_create(ctx.get(),&pair,secret.data())==1,"keypair");
    require(secp256k1_keypair_xonly_pub(ctx.get(),&pub,nullptr,&pair)==1,"public key");
    require(secp256k1_xonly_pubkey_serialize(ctx.get(),classical_key.data(),&pub)==1,"serialize");
    pq::Provider provider;
    require(provider.ready(),"provider required");
    const auto ml=generate();
    std::array<std::uint8_t,pq::PUBLIC_KEY_BYTES> ml_key{};
    std::size_t n=ml_key.size();
    require(EVP_PKEY_get_octet_string_param(ml.get(),OSSL_PKEY_PARAM_PUB_KEY,
        ml_key.data(),ml_key.size(),&n)==1 && n==ml_key.size(),"PQ export");
    tx::Digest program{},chain{},txid1{},txid2{};
    chain.fill(7); txid1.fill(1); txid2.fill(2);
    require(tx::key_commitment(classical_key,ml_key,program)==tx::Result::ok,"program");
    std::array<std::uint8_t,34> fixture{};
    fixture[0]=validation::FIXTURE_MARKER; fixture[1]=32;
    for(std::size_t i=0;i<program.size();++i) fixture[i+2]=program[i];
    const std::array<std::uint8_t,1> legacy{0x51};
    std::array inputs{tx::Prevout{txid1,0,1000,fixture,1},
                      tx::Prevout{txid2,0,2000,legacy,2}};
    std::array outputs{tx::Output{2900,legacy}};
    tx::Digest digest{},spending{};
    require(tx::transaction_commitment(chain,2,inputs,outputs,0,digest)==tx::Result::ok,"digest");
    require(tx::spending_commitment(digest,0,2,spending)==tx::Result::ok,"spend");
    const auto msg=validation::transcript(chain,spending,classical_key,ml_key);
    std::array<std::uint8_t,64> classical_sig{};
    require(secp256k1_schnorrsig_sign_custom(ctx.get(),classical_sig.data(),
        msg.data(),msg.size(),&pair,nullptr)==1,"classical sign");
    auto ml_sig=sign(ml,msg);
    auto raw=tx::encode_witness({classical_key,ml_key,classical_sig,ml_sig});
    require(bool(raw),"encoded witness");
    std::array auth{validation::InputAuthorization{*raw,true},
                    validation::InputAuthorization{{},false}};
    const validation::WorkBudget budget{3,5,8};
    auto run=[&](bool active=true,const pq::Provider* p=nullptr){
        return validation::check_protected_inputs(active,chain,2,inputs,outputs,0,
            auth,budget,ctx.get(),p?p:&provider);
    };
    const auto valid=run();
    require(valid.result==Result::protected_inputs_valid && valid.charged==8,"hybrid valid");
    require(run(false).result==Result::inactive,"inactive");
    require(validation::check_protected_inputs(true,chain,2,inputs,outputs,0,auth,
        {3,5,7},ctx.get(),&provider).result==Result::over_budget,"budget");
    require(validation::check_protected_inputs(true,chain,2,inputs,outputs,0,auth,
        budget,ctx.get(),nullptr).result==Result::local_error,"no provider");
    auth[0].empty_script_sig=false;
    require(run().result==Result::malformed,"nonempty scriptSig");
    auth[0].empty_script_sig=true;
    (*raw)[2]^=1;
    require(run().result==Result::invalid_signature_or_key,"key substitution");
    (*raw)[2]^=1;
    (*raw)[raw->size()-1]^=1;
    require(run().result!=Result::protected_inputs_valid,"PQ signature mutation");
    (*raw)[raw->size()-1]^=1;
    // First classical signature byte: count + key prefixes/payloads + sig prefix.
    (*raw)[1990]^=1;
    require(run().result==Result::invalid_signature_or_key,"classical signature mutation");
    (*raw)[1990]^=1;
    chain[0]^=1;
    require(run().result==Result::invalid_signature_or_key,"wrong chain");
    chain[0]^=1;
    outputs[0].amount--;
    require(run().result==Result::invalid_signature_or_key,"wrong output amount");
    outputs[0].amount++;
    inputs[1].amount--;
    require(run().result==Result::invalid_signature_or_key,"wrong legacy prevout amount");
    inputs[1].amount++;
    require(run().result==Result::protected_inputs_valid,"recovered original fixture");
    inputs[0].script=legacy;
    require(run().result==Result::no_protected_inputs,"not applicable, not transaction-valid");
    std::vector<tx::Output> many(tx::MAX_RECORDS+1,outputs[0]);
    require(validation::check_protected_inputs(true,chain,2,inputs,many,0,auth,
        budget,ctx.get(),&provider).result==Result::no_protected_inputs,"large legacy output set not subject to candidate bounds");
    inputs[0].script=fixture;
    require(validation::check_protected_inputs(true,chain,2,inputs,many,0,auth,
        budget,ctx.get(),&provider).result==Result::malformed,"large protected output set bounded");
}
