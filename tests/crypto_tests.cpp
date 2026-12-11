#include "aes.hpp"
#include "dh.hpp"
#include "hashing.hpp"
#include "hmac.hpp"
#include "handshake.hpp"
#include "kdf.hpp"
#include "packet.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include <thread>
#include <sys/socket.h>
#include <unistd.h>

namespace {
int passed = 0;

void check(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
    ++passed;
    std::cout << "[PASS] " << message << '\n';
}

template <typename F>
void check_throws(F&& fn, const std::string& message) {
    bool threw = false;
    try { fn(); } catch (const std::exception&) { threw = true; }
    check(threw, message);
}

std::vector<uint8_t> bytes(const std::string& s) {
    return {s.begin(), s.end()};
}

bool all_different(const Key32& a, const Key32& b) {
    return a != b;
}
}

int main() {
    try {
        // SHA-256 known-answer test: SHA256("abc").
        const auto digest = sha256(bytes("abc"));
        const std::string expected =
            "ba7816bf8f01cfea414140de5dae2223"
            "b00361a396177a9cb410ff61f20015ad";
        static constexpr char hex[] = "0123456789abcdef";
        std::string actual;
        for (uint8_t b : digest) {
            actual.push_back(hex[b >> 4]);
            actual.push_back(hex[b & 0x0f]);
        }
        check(actual == expected, "SHA-256 known-answer test");

        // Both ephemeral X25519 parties must derive the same 32-byte secret.
        const DHKeyPair alice = generate_dh_keypair();
        const DHKeyPair bob = generate_dh_keypair();
        const Key32 alice_secret = compute_shared_secret(alice.private_key, bob.public_key);
        const Key32 bob_secret = compute_shared_secret(bob.private_key, alice.public_key);
        check(alice_secret == bob_secret, "X25519 shared-secret agreement");

        // The PSK and transcript hash must influence the session key schedule.
        Key32 psk{};
        Key32 other_psk{};
        Hash32 transcript{};
        for (size_t i = 0; i < 32; ++i) {
            psk[i] = static_cast<uint8_t>(i + 1);
            other_psk[i] = static_cast<uint8_t>(i + 2);
            transcript[i] = static_cast<uint8_t>(0xa0 + i);
        }
        const SessionKeys keys = derive_session_keys(alice_secret, psk, transcript);
        const SessionKeys changed_psk = derive_session_keys(alice_secret, other_psk, transcript);
        const SessionKeys changed_transcript = derive_session_keys(alice_secret, psk, sha256(bytes("different transcript")));
        check(all_different(keys.c2s_aes, keys.c2s_hmac) &&
              all_different(keys.c2s_aes, keys.s2c_aes) &&
              all_different(keys.client_finished, keys.server_finished),
              "HKDF produces distinct traffic and Finished keys");
        check(keys.c2s_aes != changed_psk.c2s_aes,
              "PSK contributes to session key derivation");
        check(keys.c2s_aes != changed_transcript.c2s_aes,
              "Handshake transcript contributes to session key derivation");

        // Exercise the complete client/server handshake over a local socket pair.
        {
            int sockets[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
                throw std::runtime_error("socketpair failed for handshake test");
            SessionKeys client_keys{}, server_keys{};
            std::exception_ptr client_error, server_error;
            std::thread server_thread([&] {
                try { server_keys = perform_handshake(sockets[1], true, psk); }
                catch (...) { server_error = std::current_exception(); }
                close(sockets[1]);
            });
            try { client_keys = perform_handshake(sockets[0], false, psk); }
            catch (...) { client_error = std::current_exception(); }
            close(sockets[0]);
            server_thread.join();
            check(!client_error && !server_error &&
                  client_keys.c2s_aes == server_keys.c2s_aes &&
                  client_keys.s2c_hmac == server_keys.s2c_hmac,
                  "Client and server complete authenticated PSK handshake");
        }
        {
            int sockets[2];
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0)
                throw std::runtime_error("socketpair failed for negative handshake test");
            Key32 incorrect_psk = psk;
            incorrect_psk[0] ^= 0x40;
            bool client_rejected = false, server_rejected = false;
            std::thread server_thread([&] {
                try { (void)perform_handshake(sockets[1], true, psk); }
                catch (...) { server_rejected = true; }
                close(sockets[1]);
            });
            try { (void)perform_handshake(sockets[0], false, incorrect_psk); }
            catch (...) { client_rejected = true; }
            close(sockets[0]);
            server_thread.join();
            check(client_rejected && server_rejected,
                  "Handshake fails when peers use different PSKs");
        }

        // AES-CBC round trip, including binary bytes and an empty plaintext.
        const std::vector<uint8_t> message{0x00, 0x01, 0x02, 0x7f, 0x80, 0xfe, 0xff};
        const EncryptedData encrypted = aes_encrypt(keys.c2s_aes, message);
        check(aes_decrypt(keys.c2s_aes, encrypted) == message,
              "AES-256-CBC binary plaintext round trip");
        const auto empty_encrypted = aes_encrypt(keys.c2s_aes, {});
        check(aes_decrypt(keys.c2s_aes, empty_encrypted).empty(),
              "AES-256-CBC empty plaintext round trip");

        // HMAC correctness and tamper detection.
        const auto mac_input = bytes("authenticated test data");
        const Mac32 tag = compute_hmac(keys.c2s_hmac, mac_input);
        check(verify_hmac(keys.c2s_hmac, mac_input, tag), "HMAC-SHA256 verification");
        auto modified_input = mac_input;
        modified_input[0] ^= 0x01;
        check(!verify_hmac(keys.c2s_hmac, modified_input, tag),
              "HMAC rejects modified message data");

        // Packet tests exercise Encrypt-then-MAC, direction binding and ordering.
        const SecurePacket packet = secure_encrypt(keys.c2s_aes, keys.c2s_hmac,
                                                   7, 0, bytes("hello secure chat"));
        check(secure_decrypt(keys.c2s_aes, keys.c2s_hmac, 7, 0, packet) == bytes("hello secure chat"),
              "Authenticated packet round trip");
        check_throws([&] { (void)secure_decrypt(keys.c2s_aes, keys.c2s_hmac, 8, 0, packet); },
                     "Packet with unexpected sequence number is rejected");
        check_throws([&] { (void)secure_decrypt(keys.c2s_aes, keys.c2s_hmac, 7, 1, packet); },
                     "Packet with wrong direction is rejected");

        SecurePacket changed_tag = packet;
        changed_tag.tag[0] ^= 0x80;
        check_throws([&] { (void)secure_decrypt(keys.c2s_aes, keys.c2s_hmac, 7, 0, changed_tag); },
                     "Packet with modified authentication tag is rejected");

        SecurePacket changed_ciphertext = packet;
        changed_ciphertext.ciphertext[0] ^= 0x01;
        check_throws([&] { (void)secure_decrypt(keys.c2s_aes, keys.c2s_hmac, 7, 0, changed_ciphertext); },
                     "Packet with modified ciphertext is rejected before decryption");

        std::cout << "\nAll " << passed << " checks passed.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[FAIL] " << e.what() << '\n';
        return 1;
    }
}
