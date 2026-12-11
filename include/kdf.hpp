#pragma once
#include "types.hpp"
SessionKeys derive_session_keys(const Key32& shared_secret, const Key32& psk, const Hash32& transcript_hash);
