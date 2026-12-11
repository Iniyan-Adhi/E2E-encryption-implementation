#pragma once
#include "types.hpp"
EncryptedData aes_encrypt(const Key32&, const std::vector<uint8_t>&);
std::vector<uint8_t> aes_decrypt(const Key32&, const EncryptedData&);
