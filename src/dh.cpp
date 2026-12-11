#include "dh.hpp"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <memory>
#include <stdexcept>
using PKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Ctx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
DHKeyPair generate_dh_keypair() {
    Ctx c(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* raw = nullptr;
    if (!c || EVP_PKEY_keygen_init(c.get()) <= 0 || EVP_PKEY_keygen(c.get(), &raw) <= 0) throw std::runtime_error("X25519 key generation failed");
    PKey p(raw, EVP_PKEY_free); DHKeyPair out; size_t a=32,b=32;
    if (EVP_PKEY_get_raw_private_key(p.get(),out.private_key.data(),&a)<=0 || EVP_PKEY_get_raw_public_key(p.get(),out.public_key.data(),&b)<=0 || a!=32 || b!=32) throw std::runtime_error("X25519 key extraction failed");
    return out;
}
Key32 compute_shared_secret(const Key32& priv, const Key32& peer) {
    PKey own(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519,nullptr,priv.data(),32),EVP_PKEY_free);
    PKey other(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,nullptr,peer.data(),32),EVP_PKEY_free);
    if (!own || !other) throw std::runtime_error("Invalid X25519 key");
    Ctx c(EVP_PKEY_CTX_new(own.get(),nullptr),EVP_PKEY_CTX_free); Key32 secret{}; size_t n=32;
    if (!c || EVP_PKEY_derive_init(c.get())<=0 || EVP_PKEY_derive_set_peer(c.get(),other.get())<=0 || EVP_PKEY_derive(c.get(),secret.data(),&n)<=0 || n!=32) throw std::runtime_error("X25519 derivation failed");
    uint8_t acc=0; for (auto b:secret) acc|=b; if (!acc) { OPENSSL_cleanse(secret.data(),secret.size()); throw std::runtime_error("All-zero X25519 secret"); }
    return secret;
}
