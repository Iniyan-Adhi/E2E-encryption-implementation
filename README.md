# SecureChat

**A C++17 encrypted TCP chat application built to explore authenticated key exchange and secure message transport.**

SecureChat is a small systems-programming project that implements the cryptographic building blocks behind a secure communication channel. Two peers establish a shared session using ephemeral X25519 keys and a pre-shared key (PSK), confirm that both sides derived the same secrets, and then exchange authenticated, encrypted messages over TCP.

The project is intended as a practical demonstration of modern cryptographic APIs, protocol composition, network programming, and defensive handling of untrusted packets. It is an educational implementation—not a replacement for TLS.

## What it demonstrates

- **C++17 systems programming:** modular code, resource handling, byte-level serialization, and POSIX socket programming.
- **Authenticated key exchange:** ephemeral X25519 Diffie–Hellman combined with a high-entropy pre-shared key.
- **Key derivation:** HKDF-SHA256 derives independent keys for each traffic direction and for handshake confirmation.
- **Mutual key confirmation:** role-specific HMAC-SHA256 Finished messages bind the handshake to its transcript before chat traffic begins.
- **Confidentiality and integrity:** AES-256-CBC encryption paired with HMAC-SHA256 using Encrypt-then-MAC.
- **Protocol-level protections:** transcript hashing, fresh nonces, direction binding, sequence-number checks, and length-prefixed TCP framing.
- **OpenSSL integration:** cryptographic operations use OpenSSL's EVP, RAND, and HMAC APIs rather than handwritten primitives.

## Architecture

```text
                  TCP connection
       ┌─────────────────────────────────┐
       │                                 │
    Client                            Server
       │                                 │
       ├──── ephemeral X25519 hello ────►│
       │◄─── ephemeral X25519 hello ─────┤
       │                                 │
       ├──── client Finished (HMAC) ─────►│
       │◄─── server Finished (HMAC) ──────┤
       │                                 │
       ╞════ authenticated session ══════╡
       │                                 │
       ◄════ encrypted, authenticated ═══►│
                    messages
```

### Handshake and key schedule

1. Each peer creates a fresh ephemeral X25519 key pair and a cryptographically random 32-byte nonce.
2. The peers exchange their public keys and nonces over the TCP connection.
3. Both sides construct the same role-ordered transcript and hash it with SHA-256.
4. HKDF-SHA256 derives six independent 32-byte keys from the X25519 shared secret and the shared PSK, using the transcript hash as salt.
5. The client and server exchange distinct, transcript-bound Finished MACs. Application messages are accepted only after key confirmation succeeds.

### Protected message flow

Each direction has its own AES key, HMAC key, and sequence counter. A message is encrypted with AES-256-CBC using a fresh random IV. The sender then authenticates the direction, sequence number, IV, and ciphertext with HMAC-SHA256. The receiver checks the sequence number and verifies the MAC **before** attempting decryption.

This separation makes the message flow easier to reason about and demonstrates the Encrypt-then-MAC construction without conflating encryption and authentication keys.

## Technology

| Area | Choice |
|---|---|
| Language | C++17 |
| Build system | CMake 3.16+ |
| Cryptography | OpenSSL 1.1.1+ (tested with OpenSSL 3.x) |
| Key exchange | X25519 |
| KDF / hash | HKDF-SHA256 / SHA-256 |
| Authentication | HMAC-SHA256 |
| Symmetric encryption | AES-256-CBC |
| Transport | TCP over POSIX IPv4 sockets |
| Concurrency | C++ threads |

## Build

### Dependencies

On Debian, Ubuntu, or Kali Linux:

```bash
sudo apt update
sudo apt install build-essential cmake libssl-dev
```

You will need a C++17-compatible compiler, CMake 3.16 or newer, OpenSSL development headers, and a POSIX environment.

### Compile

From the repository root:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

The executable is created at `build/secure-chat`.

## Run a chat session

### 1. Generate a pre-shared key

Generate a fresh 32-byte key:

```bash
./build/secure-chat --gen-psk
```

The program prints a 64-character hexadecimal representation. Transfer this key to the other peer through a separate trusted channel. **Do not** send it over the connection being protected, commit it to source control, or replace it with a human-memorable password.

### 2. Start the server

```bash
./build/secure-chat server YOUR_64_CHARACTER_PSK
```

The server listens on TCP port `5555` on all IPv4 interfaces and accepts one client connection.

### 3. Connect the client

On the same machine:

```bash
./build/secure-chat client 127.0.0.1 YOUR_64_CHARACTER_PSK
```

For a remote peer, replace `127.0.0.1` with the server's reachable IPv4 address and ensure TCP port `5555` is permitted by the server's firewall.

Once the authenticated handshake completes, both terminals can send messages. Enter `/quit` to close the session.

## Repository layout

```text
secure-chat/
├── CMakeLists.txt
├── README.md
├── include/
│   ├── aes.hpp
│   ├── dh.hpp
│   ├── handshake.hpp
│   ├── hashing.hpp
│   ├── hmac.hpp
│   ├── kdf.hpp
│   ├── packet.hpp
│   └── types.hpp
└── src/
    ├── aes.cpp
    ├── dh.cpp
    ├── handshake.cpp
    ├── hashing.cpp
    ├── hmac.cpp
    ├── kdf.cpp
    ├── main.cpp
    └── packet.cpp
```

| Module | Responsibility |
|---|---|
| `dh` | X25519 key generation and shared-secret derivation |
| `handshake` | PSK parsing/generation, transcript construction, HKDF inputs, and mutual key confirmation |
| `kdf` | Session-key derivation |
| `hashing` / `hmac` | SHA-256 and HMAC-SHA256 operations |
| `aes` | AES-256-CBC encryption and decryption |
| `packet` | Authenticated packet creation and verification |
| `main` | TCP setup, framing, and concurrent chat loops |

## Engineering considerations and scope

A few deliberate choices make the implementation useful to study:

- Ephemeral X25519 keys and fresh nonces are generated for each connection.
- The handshake transcript is role ordered and included in the key derivation and Finished authentication.
- Traffic keys are separated by direction and purpose.
- Packet authentication is checked before ciphertext is decrypted.
- TCP is treated as a byte stream: messages use explicit length prefixes and bounded frame sizes.
- OpenSSL supplies the cryptographic primitives; the project focuses on composing them into a protocol.

### Security limitations

This is a learning project and has **not** undergone an independent security audit. It should not be used to protect sensitive production traffic.

- The PSK must be a uniformly random 32-byte secret. Anyone who obtains it can impersonate either peer.
- There is no certificate or public-key identity infrastructure; peers authenticate possession of the shared PSK.
- The implementation does not provide production-grade denial-of-service controls, connection management, or periodic rekeying.
- AES-CBC is used to demonstrate Encrypt-then-MAC. A production design should generally prefer a well-reviewed TLS 1.3 implementation or an established AEAD-based protocol.
- The current server accepts one client per process and uses IPv4 POSIX sockets.

## Possible extensions

Good next steps for further systems and security work include:

- Add automated unit and integration tests for cryptographic primitives, handshake failures, malformed frames, and tampered packets.
- Add graceful multi-client handling and more robust connection lifecycle management.
- Add protocol version negotiation and explicit handshake timeouts.
- Explore an AEAD-based record layer and compare its design with Encrypt-then-MAC.
- Run static analysis and sanitizers, and document reproducible test results.

## License

No license has been specified yet. Add a license before redistributing or accepting external contributions.

## Tests

The project includes a CTest-backed test executable covering the cryptographic
primitives and the protocol's key security properties:

- SHA-256 known-answer test (`"abc"`).
- X25519 shared-secret agreement between independently generated key pairs.
- HKDF key separation, and sensitivity to changes in the PSK and handshake transcript.
- AES-256-CBC round trips for binary and empty plaintexts.
- HMAC-SHA256 verification and modified-message rejection.
- Authenticated packet round trips, sequence-number and direction checks, and
  rejection of modified tags and ciphertext.
- A client/server handshake over a local socket pair, including rejection when
  the peers use different PSKs.

Build and run the tests from the repository root:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

To see each individual check reported by the test executable:

```bash
./build/securechat-tests
```

These are functional and regression tests, not a formal cryptographic audit,
fuzzing campaign, or proof of protocol security.
