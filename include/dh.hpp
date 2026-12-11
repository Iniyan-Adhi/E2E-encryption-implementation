#pragma once
#include "types.hpp"
DHKeyPair generate_dh_keypair();
Key32 compute_shared_secret(const Key32& private_key, const Key32& peer_public_key);
