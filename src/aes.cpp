#include "aes.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <memory>
#include <stdexcept>
#include <climits>

EncryptedData aes_encrypt(const Key32& key, const std::vector<uint8_t>& plaintext) {
    if (plaintext.size() > static_cast<size_t>(INT_MAX)) throw std::runtime_error("Plaintext too large");
    EncryptedData out;
    if (RAND_bytes(out.iv.data(), static_cast<int>(out.iv.size())) != 1) throw std::runtime_error("IV generation failed");
    using Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, key.data(), out.iv.data()) != 1) throw std::runtime_error("AES initialization failed");
    out.ciphertext.resize(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    uint8_t dummy = 0; const uint8_t* input = plaintext.empty() ? &dummy : plaintext.data();
    int n = 0, total = 0;
    if (EVP_EncryptUpdate(ctx.get(), out.ciphertext.data(), &n, input, static_cast<int>(plaintext.size())) != 1) throw std::runtime_error("AES encryption failed");
    total += n;
    if (EVP_EncryptFinal_ex(ctx.get(), out.ciphertext.data() + total, &n) != 1) throw std::runtime_error("AES finalization failed");
    total += n; out.ciphertext.resize(static_cast<size_t>(total)); return out;
}

std::vector<uint8_t> aes_decrypt(const Key32& key, const EncryptedData& in) {
    if (in.ciphertext.empty() || in.ciphertext.size() % 16 || in.ciphertext.size() > static_cast<size_t>(INT_MAX)) throw std::runtime_error("Invalid ciphertext length");
    using Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, key.data(), in.iv.data()) != 1) throw std::runtime_error("AES decryption initialization failed");
    std::vector<uint8_t> plain(in.ciphertext.size() + EVP_MAX_BLOCK_LENGTH);
    int n = 0, total = 0;
    if (EVP_DecryptUpdate(ctx.get(), plain.data(), &n, in.ciphertext.data(), static_cast<int>(in.ciphertext.size())) != 1) throw std::runtime_error("AES decryption failed");
    total += n;
    if (EVP_DecryptFinal_ex(ctx.get(), plain.data() + total, &n) != 1) throw std::runtime_error("Invalid padding");
    total += n; plain.resize(static_cast<size_t>(total)); return plain;
}
