// SPDX-License-Identifier: MIT
#include "provider.hpp"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <array>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <vector>

using namespace profundus::pq;
namespace {
void require(bool condition, const char* message) {
    if (!condition) { std::cerr << message << '\n'; std::exit(1); }
}
}
int main() {
    Provider provider;
    require(provider.ready(), "ML-DSA-65 provider required");
    using Ctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    Ctx gen(EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", "provider=default"),
            EVP_PKEY_CTX_free);
    require(bool(gen) && EVP_PKEY_keygen_init(gen.get()) == 1, "keygen init");
    EVP_PKEY* raw = nullptr;
    const int rc = EVP_PKEY_generate(gen.get(), &raw);
    Key key(raw, EVP_PKEY_free);
    require(rc == 1 && bool(key), "disposable key generation");
    std::array<std::uint8_t, PUBLIC_KEY_BYTES> pk{};
    std::size_t n = 0;
    require(EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY,
        pk.data(), pk.size(), &n) == 1 && n == pk.size(), "public key export");
    const std::array<std::uint8_t, 4> message{0, 1, 2, 3};
    Md sign(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(bool(sign) && EVP_DigestSignInit_ex(sign.get(), nullptr, nullptr, nullptr,
        "provider=default", key.get(), nullptr) == 1, "sign init");
    std::array<std::uint8_t, SIGNATURE_BYTES> sig{};
    n = sig.size();
    require(EVP_DigestSign(sign.get(), sig.data(), &n, message.data(), message.size()) == 1 &&
        n == sig.size(), "sign");
    require(provider.verify(pk, message, sig) == Result::valid, "round trip");
    auto changed = message;
    changed[0] ^= 1;
    require(provider.verify(pk, changed, sig) == Result::invalid, "wrong message");
    sig[0] ^= 1;
    require(provider.verify(pk, message, sig) == Result::invalid, "wrong signature");
    sig[0] ^= 1;
    require(provider.verify(Bytes(pk).first(pk.size()-1), message, sig) == Result::malformed,
        "key length");
    require(provider.verify(pk, message, Bytes(sig).first(sig.size()-1)) == Result::malformed,
        "signature length");
    const std::vector<std::uint8_t> large(MAX_MESSAGE_BYTES + 1);
    require(provider.verify(pk, large, sig) == Result::malformed, "message bound");
    require(provider.verify(pk, message, sig) == Result::valid, "repeat after invalid input");
}
