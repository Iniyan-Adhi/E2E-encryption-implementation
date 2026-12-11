#include "handshake.hpp"
#include "dh.hpp"
#include "hashing.hpp"
#include "hmac.hpp"
#include "kdf.hpp"
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <cerrno>
#include <stdexcept>
#include <string>
#include <vector>
#include <cctype>
#include <sys/socket.h>

static bool send_all(int fd,const uint8_t* p,size_t n){while(n){ssize_t k=send(fd,p,n,MSG_NOSIGNAL);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=static_cast<size_t>(k);}return true;}
static bool recv_all(int fd,uint8_t* p,size_t n){while(n){ssize_t k=recv(fd,p,n,0);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=static_cast<size_t>(k);}return true;}
static std::vector<uint8_t> finished_data(const char* label,const Hash32& hash){std::vector<uint8_t>d(label,label+std::char_traits<char>::length(label));d.insert(d.end(),hash.begin(),hash.end());return d;}
static Mac32 finished_mac(const Key32& key,const char* label,const Hash32& hash){return compute_hmac(key,finished_data(label,hash));}
SessionKeys perform_handshake(int fd,bool server,const Key32& psk){
    // Each hello is exactly 32-byte ephemeral public key || 32-byte random nonce.
    DHKeyPair own=generate_dh_keypair(); std::array<uint8_t,64> own_hello{},peer_hello{};
    std::copy(own.public_key.begin(),own.public_key.end(),own_hello.begin());
    if(RAND_bytes(own_hello.data()+32,32)!=1)throw std::runtime_error("Handshake nonce generation failed");
    if(server){
        if(!recv_all(fd,peer_hello.data(),peer_hello.size()))throw std::runtime_error("Failed to receive client hello");
        if(!send_all(fd,own_hello.data(),own_hello.size()))throw std::runtime_error("Failed to send server hello");
    }else{
        if(!send_all(fd,own_hello.data(),own_hello.size()))throw std::runtime_error("Failed to send client hello");
        if(!recv_all(fd,peer_hello.data(),peer_hello.size()))throw std::runtime_error("Failed to receive server hello");
    }
    Key32 peer_pub{}; const auto& client_hello=server?peer_hello:own_hello; const auto& server_hello=server?own_hello:peer_hello;
    std::copy_n((server?peer_hello:peer_hello).begin(),32,peer_pub.begin());
    Key32 shared=compute_shared_secret(own.private_key,peer_pub);
    static constexpr uint8_t prefix[]={'S','e','c','u','r','e','C','h','a','t','-','v','1',0};
    std::vector<uint8_t> transcript(std::begin(prefix),std::end(prefix)); transcript.insert(transcript.end(),client_hello.begin(),client_hello.end()); transcript.insert(transcript.end(),server_hello.begin(),server_hello.end());
    Hash32 th=sha256(transcript); SessionKeys keys=derive_session_keys(shared,psk,th); OPENSSL_cleanse(shared.data(),shared.size()); OPENSSL_cleanse(own.private_key.data(),own.private_key.size());
    if(server){
        Mac32 got{}; if(!recv_all(fd,got.data(),got.size()))throw std::runtime_error("Missing client key confirmation");
        if(!verify_hmac(keys.client_finished,finished_data("client finished",th),got))throw std::runtime_error("Client key confirmation failed (wrong PSK or tampered handshake)");
        Mac32 reply=finished_mac(keys.server_finished,"server finished",th); if(!send_all(fd,reply.data(),reply.size()))throw std::runtime_error("Failed to send server key confirmation");
    }else{
        Mac32 proof=finished_mac(keys.client_finished,"client finished",th); if(!send_all(fd,proof.data(),proof.size()))throw std::runtime_error("Failed to send client key confirmation");
        Mac32 got{}; if(!recv_all(fd,got.data(),got.size()))throw std::runtime_error("Missing server key confirmation");
        if(!verify_hmac(keys.server_finished,finished_data("server finished",th),got))throw std::runtime_error("Server key confirmation failed (wrong PSK or tampered handshake)");
    }
    return keys;
}
Key32 parse_psk_hex(const char* s){
    if(!s||std::char_traits<char>::length(s)!=64)throw std::runtime_error("PSK must be exactly 64 hexadecimal characters (32 bytes)"); Key32 k{};
    auto nib=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;};
    for(size_t i=0;i<32;++i){int a=nib(s[2*i]),b=nib(s[2*i+1]);if(a<0||b<0)throw std::runtime_error("PSK contains a non-hexadecimal character");k[i]=static_cast<uint8_t>((a<<4)|b);}return k;
}
Key32 generate_psk(){Key32 k{};if(RAND_bytes(k.data(),static_cast<int>(k.size()))!=1)throw std::runtime_error("PSK generation failed");return k;}
