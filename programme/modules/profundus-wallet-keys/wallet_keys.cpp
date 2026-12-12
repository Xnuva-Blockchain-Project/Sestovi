// SPDX-License-Identifier: MIT
#include "wallet_keys.hpp"
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <algorithm>
#include <memory>

namespace profundus::wallet {
namespace {
constexpr std::array<std::uint8_t,4> MAGIC{'P','R','F',1};
constexpr std::size_t CHAIN=4, COMMIT=36, NONCE=68, CIPHER=80, TAG=144;
constexpr const char* PROP="provider=default";
template<class T, auto Free> struct Delete {
    void operator()(T* p) const noexcept { if(p) (void)Free(p); }
};
template<class T, auto Free> using Ptr=std::unique_ptr<T,Delete<T,Free>>;
template<std::size_t N> struct Secret {
    std::array<std::uint8_t,N> bytes{};
    Secret()=default;
    Secret(const Secret&)=delete;
    Secret& operator=(const Secret&)=delete;
    ~Secret(){ OPENSSL_cleanse(bytes.data(),bytes.size()); }
};
struct ClassicalPair {
    secp256k1_keypair pair{};
    ~ClassicalPair(){ OPENSSL_cleanse(&pair,sizeof(pair)); }
};
struct Keys {
    Ptr<secp256k1_context,secp256k1_context_destroy> ctx{
        secp256k1_context_create(SECP256K1_CONTEXT_NONE)};
    ClassicalPair classical;
    Ptr<EVP_PKEY,EVP_PKEY_free> pq_key;
    PublicPair pub{};
    bool init(Secret<64>& secret) {
        Secret<32> randomization;
        if (!ctx || RAND_priv_bytes(randomization.bytes.data(),32)!=1 ||
            secp256k1_context_randomize(ctx.get(),randomization.bytes.data())!=1 ||
            secp256k1_keypair_create(ctx.get(),&classical.pair,secret.bytes.data())!=1)
            return false;
        secp256k1_xonly_pubkey xonly;
        if (secp256k1_keypair_xonly_pub(ctx.get(),&xonly,nullptr,&classical.pair)!=1 ||
            secp256k1_xonly_pubkey_serialize(ctx.get(),pub.classical.data(),&xonly)!=1)
            return false;
        Ptr<EVP_PKEY_CTX,EVP_PKEY_CTX_free> gen{
            EVP_PKEY_CTX_new_from_name(nullptr,"ML-DSA-65",PROP)};
        auto params=std::array{
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
                secret.bytes.data()+32,32),OSSL_PARAM_construct_end()};
        if(!gen || EVP_PKEY_keygen_init(gen.get())!=1 ||
           EVP_PKEY_CTX_set_params(gen.get(),params.data())!=1) return false;
        EVP_PKEY* raw=nullptr;
        const int rc=EVP_PKEY_generate(gen.get(),&raw);
        pq_key.reset(raw);
        std::size_t n=pub.post_quantum.size();
        return rc==1 && pq_key &&
            EVP_PKEY_get_octet_string_param(pq_key.get(),OSSL_PKEY_PARAM_PUB_KEY,
                pub.post_quantum.data(),pub.post_quantum.size(),&n)==1 &&
            n==pub.post_quantum.size() &&
            tx::key_commitment(pub.classical,pub.post_quantum,pub.commitment)==tx::Result::ok;
    }
};
bool equals(Bytes a,Bytes b) {
    return a.size()==b.size() && CRYPTO_memcmp(a.data(),b.data(),a.size())==0;
}
bool seal(const Digest& chain,const Digest& commitment,Bytes key,
          Secret<64>& secret,Envelope& out) {
    if(key.size()!=32) return false;
    std::copy(MAGIC.begin(),MAGIC.end(),out.begin());
    std::copy(chain.begin(),chain.end(),out.begin()+CHAIN);
    std::copy(commitment.begin(),commitment.end(),out.begin()+COMMIT);
    if(RAND_bytes(out.data()+NONCE,12)!=1) return false;
    Ptr<EVP_CIPHER_CTX,EVP_CIPHER_CTX_free> ctx{EVP_CIPHER_CTX_new()};
    int n=0,total=0;
    if(!ctx || EVP_EncryptInit_ex(ctx.get(),EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1 ||
       EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_IVLEN,12,nullptr)!=1 ||
       EVP_EncryptInit_ex(ctx.get(),nullptr,nullptr,key.data(),out.data()+NONCE)!=1 ||
       EVP_EncryptUpdate(ctx.get(),nullptr,&n,out.data(),CIPHER)!=1 ||
       EVP_EncryptUpdate(ctx.get(),out.data()+CIPHER,&n,secret.bytes.data(),64)!=1 ||
       n!=64) return false;
    total=n;
    std::array<std::uint8_t,16> final{};
    return EVP_EncryptFinal_ex(ctx.get(),final.data(),&n)==1 && total==64 && n==0 &&
        EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_GET_TAG,16,out.data()+TAG)==1;
}
bool open(const Digest& chain,const Digest& commitment,Bytes key,Bytes envelope,
          Secret<64>& secret) {
    if(key.size()!=32 || envelope.size()!=ENVELOPE_BYTES ||
       !equals(envelope.first(4),MAGIC) ||
       !equals(envelope.subspan(CHAIN,32),chain) ||
       !equals(envelope.subspan(COMMIT,32),commitment)) return false;
    Ptr<EVP_CIPHER_CTX,EVP_CIPHER_CTX_free> ctx{EVP_CIPHER_CTX_new()};
    int n=0;
    if(!ctx || EVP_DecryptInit_ex(ctx.get(),EVP_aes_256_gcm(),nullptr,nullptr,nullptr)!=1 ||
       EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_IVLEN,12,nullptr)!=1 ||
       EVP_DecryptInit_ex(ctx.get(),nullptr,nullptr,key.data(),envelope.data()+NONCE)!=1 ||
       EVP_DecryptUpdate(ctx.get(),nullptr,&n,envelope.data(),CIPHER)!=1 ||
       EVP_DecryptUpdate(ctx.get(),secret.bytes.data(),&n,envelope.data()+CIPHER,64)!=1 ||
       n!=64) return false;
    std::array<std::uint8_t,16> tag{};
    std::copy_n(envelope.data()+TAG,16,tag.begin());
    Secret<16> final;
    // No key reconstruction or signing until GCM authenticates the entire record.
    return EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_GCM_SET_TAG,16,tag.data())==1 &&
        EVP_DecryptFinal_ex(ctx.get(),final.bytes.data(),&n)==1 && n==0;
}
bool restore(const Digest& chain,const Digest& commitment,Bytes key,Bytes envelope,
             Keys& keys) {
    Secret<64> secret;
    return open(chain,commitment,key,envelope,secret) && keys.init(secret) &&
        equals(keys.pub.commitment,commitment);
}
}
std::optional<Created> generate(const Digest& chain,Bytes wrapping_key) noexcept {
    try {
        if(wrapping_key.size()!=32) return std::nullopt;
        Secret<64> secret;
        Keys keys;
        if(!keys.ctx) return std::nullopt;
        bool valid=false;
        for(unsigned i=0;i<128;++i) {
            if(RAND_priv_bytes(secret.bytes.data(),64)!=1) return std::nullopt;
            if(secp256k1_ec_seckey_verify(keys.ctx.get(),secret.bytes.data())==1){
                valid=true; break;
            }
        }
        if(!valid || !keys.init(secret)) return std::nullopt;
        Created created{keys.pub,{}};
        if(!seal(chain,keys.pub.commitment,wrapping_key,secret,created.encrypted))
            return std::nullopt;
        return created;
    } catch(...) { return std::nullopt; }
}
std::optional<PublicPair> recover_public(const Digest& chain,const Digest& commitment,
    Bytes wrapping_key,Bytes envelope) noexcept {
    try {
        Keys keys;
        if(!restore(chain,commitment,wrapping_key,envelope,keys)) return std::nullopt;
        return keys.pub;
    } catch(...) { return std::nullopt; }
}
std::optional<std::vector<std::uint8_t>> sign_candidate(const Digest& chain,
    const Digest& commitment,const Digest& spending,Bytes wrapping_key,Bytes envelope) noexcept {
    try {
        Keys keys;
        if(!restore(chain,commitment,wrapping_key,envelope,keys)) return std::nullopt;
        const auto message=validation::transcript(chain,spending,
            keys.pub.classical,keys.pub.post_quantum);
        Secret<32> aux;
        if(RAND_priv_bytes(aux.bytes.data(),32)!=1) return std::nullopt;
        secp256k1_schnorrsig_extraparams extra=SECP256K1_SCHNORRSIG_EXTRAPARAMS_INIT;
        extra.ndata=aux.bytes.data();
        std::array<std::uint8_t,64> classical_sig{};
        if(secp256k1_schnorrsig_sign_custom(keys.ctx.get(),classical_sig.data(),
            message.data(),message.size(),&keys.classical.pair,&extra)!=1) return std::nullopt;
        Ptr<EVP_MD_CTX,EVP_MD_CTX_free> md{EVP_MD_CTX_new()};
        unsigned char empty=0;
        auto params=std::array{
            OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,&empty,0),
            OSSL_PARAM_construct_end()};
        std::array<std::uint8_t,pq::SIGNATURE_BYTES> pq_sig{};
        std::size_t n=pq_sig.size();
        if(!md || EVP_DigestSignInit_ex(md.get(),nullptr,nullptr,nullptr,PROP,
             keys.pq_key.get(),params.data())!=1 ||
           EVP_DigestSign(md.get(),pq_sig.data(),&n,message.data(),message.size())!=1 ||
           n!=pq_sig.size()) return std::nullopt;
        // Verify both produced signatures before releasing the candidate witness.
        secp256k1_xonly_pubkey pub;
        pq::Provider verifier;
        if(secp256k1_xonly_pubkey_parse(keys.ctx.get(),&pub,keys.pub.classical.data())!=1 ||
           secp256k1_schnorrsig_verify(keys.ctx.get(),classical_sig.data(),
               message.data(),message.size(),&pub)!=1 ||
           verifier.verify(keys.pub.post_quantum,message,pq_sig)!=pq::Result::valid)
            return std::nullopt;
        return tx::encode_witness({keys.pub.classical,keys.pub.post_quantum,classical_sig,pq_sig});
    } catch(...) { return std::nullopt; }
}
} // namespace profundus::wallet
