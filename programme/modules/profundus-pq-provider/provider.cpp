// SPDX-License-Identifier: MIT
#include "provider.hpp"
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <array>

namespace profundus::pq {
namespace {
template<class T, auto Free> struct Deleter {
    void operator()(T* p) const noexcept { if (p) (void)Free(p); }
};
template<class T, auto Free> using Ptr = std::unique_ptr<T, Deleter<T, Free>>;
constexpr const char* NAME = "ML-DSA-65";
constexpr const char* PROPERTIES = "provider=default";
}
struct Provider::Impl {
    // Destruction order: algorithms, provider, then private library context.
    Ptr<OSSL_LIB_CTX, OSSL_LIB_CTX_free> context{OSSL_LIB_CTX_new()};
    Ptr<OSSL_PROVIDER, OSSL_PROVIDER_unload> provider{
        context ? OSSL_PROVIDER_load(context.get(), "default") : nullptr};
    Ptr<EVP_SIGNATURE, EVP_SIGNATURE_free> signature{
        provider ? EVP_SIGNATURE_fetch(context.get(), NAME, PROPERTIES) : nullptr};
    Ptr<EVP_KEYMGMT, EVP_KEYMGMT_free> keymgmt{
        provider ? EVP_KEYMGMT_fetch(context.get(), NAME, PROPERTIES) : nullptr};
};
Provider::Provider() : impl(std::make_unique<Impl>()) {}
Provider::~Provider() = default;
bool Provider::ready() const noexcept {
    return impl && impl->context && impl->provider && impl->signature && impl->keymgmt;
}
Result Provider::verify(Bytes key, Bytes message, Bytes sig) const noexcept {
    if (key.size() != PUBLIC_KEY_BYTES || sig.size() != SIGNATURE_BYTES ||
        message.size() > MAX_MESSAGE_BYTES)
        return Result::malformed;
    if (!ready()) return Result::operational_error;
    Ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> importer{
        EVP_PKEY_CTX_new_from_name(impl->context.get(), NAME, PROPERTIES)};
    if (!importer || EVP_PKEY_fromdata_init(importer.get()) != 1)
        return Result::operational_error;
    auto params = std::array{
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
            const_cast<std::uint8_t*>(key.data()), key.size()),
        OSSL_PARAM_construct_end()};
    EVP_PKEY* raw = nullptr;
    const int imported = EVP_PKEY_fromdata(importer.get(), &raw, EVP_PKEY_PUBLIC_KEY,
                                          params.data());
    Ptr<EVP_PKEY, EVP_PKEY_free> public_key{raw};
    // Import errors remain ambiguous until adversarial input/fault qualification.
    if (imported != 1 || !public_key) return Result::operational_error;
    Ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_free> verifier{
        EVP_PKEY_CTX_new_from_pkey(impl->context.get(), public_key.get(), PROPERTIES)};
    unsigned char empty = 0;
    auto verify_params = std::array{
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, &empty, 0),
        OSSL_PARAM_construct_end()};
    // Explicit algorithm and one-shot message interface; pure mode defaults
    // apply. Never set the test-only message encoding or mu overrides.
    if (!verifier || EVP_PKEY_verify_message_init(verifier.get(), impl->signature.get(),
                                                  verify_params.data()) != 1)
        return Result::operational_error;
    const int rc = EVP_PKEY_verify(verifier.get(), sig.data(), sig.size(),
                                  message.empty() ? &empty : message.data(), message.size());
    if (rc == 1) return Result::valid;
    if (rc == 0) return Result::invalid;
    return Result::operational_error;
}
} // namespace profundus::pq
