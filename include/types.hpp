#pragma once
#include <array>
#include <cstdint>
#include <vector>

using Key32 = std::array<uint8_t, 32>;
using Hash32 = std::array<uint8_t, 32>;
using Mac32 = std::array<uint8_t, 32>;
using IV = std::array<uint8_t, 16>;

struct EncryptedData { IV iv{}; std::vector<uint8_t> ciphertext; };
struct DHKeyPair { Key32 private_key{}; Key32 public_key{}; };
struct SessionKeys {
    Key32 c2s_aes{}, c2s_hmac{}, s2c_aes{}, s2c_hmac{};
    Key32 client_finished{}, server_finished{};
};
struct SecurePacket { uint64_t sequence_number{}; IV iv{}; std::vector<uint8_t> ciphertext; Mac32 tag{}; };
