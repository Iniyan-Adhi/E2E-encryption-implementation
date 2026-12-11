#pragma once
#include "types.hpp"
#include "aes.hpp"
#include "hmac.hpp"
SecurePacket secure_encrypt(const Key32&, const Key32&, uint64_t, uint8_t, const std::vector<uint8_t>&);
std::vector<uint8_t> secure_decrypt(const Key32&, const Key32&, uint64_t, uint8_t, const SecurePacket&);
