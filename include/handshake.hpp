#pragma once
#include "types.hpp"
#include <cstdint>
SessionKeys perform_handshake(int socket_fd, bool is_server, const Key32& psk);
Key32 parse_psk_hex(const char* hex);
Key32 generate_psk();
