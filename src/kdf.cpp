#include "kdf.hpp"
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/crypto.h>
#include <memory>
#include <algorithm>
#include <stdexcept>
#include <vector>
SessionKeys derive_session_keys(const Key32& secret,const Key32& psk,const Hash32& th) {
    using Ctx=std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)>; Ctx c(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,nullptr),EVP_PKEY_CTX_free);
    std::array<uint8_t,64> ikm{}; std::copy(secret.begin(),secret.end(),ikm.begin()); std::copy(psk.begin(),psk.end(),ikm.begin()+32);
    if (!c || EVP_PKEY_derive_init(c.get())<=0 || EVP_PKEY_CTX_hkdf_mode(c.get(),EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND)<=0 || EVP_PKEY_CTX_set_hkdf_md(c.get(),EVP_sha256())<=0 || EVP_PKEY_CTX_set1_hkdf_salt(c.get(),th.data(),th.size())<=0 || EVP_PKEY_CTX_set1_hkdf_key(c.get(),ikm.data(),ikm.size())<=0) { OPENSSL_cleanse(ikm.data(),ikm.size()); throw std::runtime_error("HKDF initialization failed"); }
    static constexpr unsigned char info[]="SecureChat-v1 six independent session keys"; if (EVP_PKEY_CTX_add1_hkdf_info(c.get(),info,sizeof(info)-1)<=0) throw std::runtime_error("HKDF info failed");
    std::array<uint8_t,192> out{}; size_t n=out.size(); if (EVP_PKEY_derive(c.get(),out.data(),&n)<=0 || n!=out.size()) throw std::runtime_error("HKDF derivation failed");
    OPENSSL_cleanse(ikm.data(),ikm.size()); SessionKeys k; auto p=out.begin();
    auto take=[&](Key32& dst){std::copy_n(p,32,dst.begin());p+=32;}; take(k.c2s_aes);take(k.c2s_hmac);take(k.s2c_aes);take(k.s2c_hmac);take(k.client_finished);take(k.server_finished); OPENSSL_cleanse(out.data(),out.size()); return k;
}
