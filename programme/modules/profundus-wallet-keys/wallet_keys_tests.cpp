// SPDX-License-Identifier: MIT
#include "wallet_keys.hpp"
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <cstdlib>
#include <iostream>
#include <memory>

using namespace profundus;
namespace {
void require(bool ok,const char* label) {
    if(!ok){std::cerr<<label<<'\n';std::exit(1);}
}
struct WrappingKey {
    std::array<std::uint8_t,32> bytes{};
    ~WrappingKey(){OPENSSL_cleanse(bytes.data(),bytes.size());}
};
}
int main(){
    WrappingKey key,wrong;
    require(RAND_priv_bytes(key.bytes.data(),32)==1 &&
            RAND_priv_bytes(wrong.bytes.data(),32)==1,"disposable wrapping keys");
    tx::Digest chain{},other_chain{},txid{};
    chain.fill(7);other_chain.fill(8);txid.fill(9);
    const auto made=wallet::generate(chain,key.bytes);
    require(bool(made),"generate encrypted pair");
    const auto& program=made->public_pair.commitment;
    const auto restored=wallet::recover_public(chain,program,key.bytes,made->encrypted);
    require(restored && restored->classical==made->public_pair.classical &&
            restored->post_quantum==made->public_pair.post_quantum &&
            restored->commitment==program,"restore both public keys");
    require(!wallet::recover_public(chain,program,wrong.bytes,made->encrypted),"wrong wrapping key");
    require(!wallet::recover_public(other_chain,program,key.bytes,made->encrypted),"wrong chain");
    auto other_program=program;other_program[0]^=1;
    require(!wallet::recover_public(chain,other_program,key.bytes,made->encrypted),"wrong commitment");
    for(std::size_t pos:{0u,4u,36u,68u,80u,143u,144u,159u}){
        auto modified=made->encrypted;modified[pos]^=1;
        require(!wallet::recover_public(chain,program,key.bytes,modified),"tamper rejected");
    }
    require(!wallet::recover_public(chain,program,key.bytes,
        tx::Bytes(made->encrypted).first(wallet::ENVELOPE_BYTES-1)),"truncation");
    require(!wallet::generate(chain,tx::Bytes(key.bytes).first(31)),"wrong key length");
    // No in-memory private key survived generate; sign reconstructs the pair
    // from the authenticated envelope for a disposable synthetic transaction.
    std::array<std::uint8_t,34> fixture{};
    fixture[0]=validation::FIXTURE_MARKER;fixture[1]=32;
    for(std::size_t i=0;i<program.size();++i)fixture[i+2]=program[i];
    const std::array<std::uint8_t,1> script{0x51};
    const std::array inputs{tx::Prevout{txid,0,1000,fixture,1}};
    std::array outputs{tx::Output{900,script}};
    tx::Digest digest{},spending{};
    require(tx::transaction_commitment(chain,2,inputs,outputs,0,digest)==tx::Result::ok,"digest");
    require(tx::spending_commitment(digest,0,1,spending)==tx::Result::ok,"spending");
    const auto witness=wallet::sign_candidate(chain,program,spending,key.bytes,made->encrypted);
    require(bool(witness),"restored signing");
    require(!wallet::sign_candidate(chain,program,spending,wrong.bytes,made->encrypted),"wrong key cannot sign");
    std::unique_ptr<secp256k1_context,decltype(&secp256k1_context_destroy)>
        ctx(secp256k1_context_create(SECP256K1_CONTEXT_NONE),secp256k1_context_destroy);
    pq::Provider verifier;
    const std::array auth{validation::InputAuthorization{*witness,true}};
    auto check=[&](bool active){return validation::check_protected_inputs(active,
        chain,2,inputs,outputs,0,auth,{0,5,5},ctx.get(),&verifier).result;};
    require(check(true)==validation::Result::protected_inputs_valid,"restored pair verifies");
    require(check(false)==validation::Result::inactive,"preactivation refusal");
    outputs[0].amount--;
    require(check(true)==validation::Result::invalid_signature_or_key,"changed payment");
}
