#include "hmac.hpp"
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdexcept>
Mac32 compute_hmac(const Key32& key,const std::vector<uint8_t>& data) {
    Mac32 out{}; unsigned int n=0;
    if (!HMAC(EVP_sha256(),key.data(),static_cast<int>(key.size()),data.data(),data.size(),out.data(),&n) || n!=out.size()) throw std::runtime_error("HMAC-SHA256 failed"); return out;
}
bool verify_hmac(const Key32& key,const std::vector<uint8_t>& data,const Mac32& tag) { auto expected=compute_hmac(key,data); return CRYPTO_memcmp(expected.data(),tag.data(),tag.size())==0; }
