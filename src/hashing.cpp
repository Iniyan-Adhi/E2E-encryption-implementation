#include "hashing.hpp"
#include <openssl/evp.h>
#include <memory>
#include <stdexcept>
Hash32 sha256(const std::vector<uint8_t>& data) {
    using Ctx=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>; Ctx c(EVP_MD_CTX_new(),EVP_MD_CTX_free); Hash32 h{}; unsigned int n=0;
    if (!c || EVP_DigestInit_ex(c.get(),EVP_sha256(),nullptr)!=1 || (!data.empty() && EVP_DigestUpdate(c.get(),data.data(),data.size())!=1) || EVP_DigestFinal_ex(c.get(),h.data(),&n)!=1 || n!=32) throw std::runtime_error("SHA-256 failed"); return h;
}
