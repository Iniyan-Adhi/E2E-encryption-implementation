#pragma once
#include "types.hpp"
Mac32 compute_hmac(const Key32&, const std::vector<uint8_t>&);
bool verify_hmac(const Key32&, const std::vector<uint8_t>&, const Mac32&);
