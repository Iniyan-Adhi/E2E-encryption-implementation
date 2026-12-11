#include "packet.hpp"
#include <stdexcept>
static std::vector<uint8_t> mac_input(uint64_t seq,uint8_t dir,const IV& iv,const std::vector<uint8_t>& ct) {
    std::vector<uint8_t> d; d.reserve(25+ct.size()); d.push_back(dir); for(int i=7;i>=0;--i)d.push_back(static_cast<uint8_t>(seq>>(i*8))); d.insert(d.end(),iv.begin(),iv.end()); d.insert(d.end(),ct.begin(),ct.end()); return d;
}
SecurePacket secure_encrypt(const Key32& ak,const Key32& mk,uint64_t seq,uint8_t dir,const std::vector<uint8_t>& plain) { auto e=aes_encrypt(ak,plain); auto m=mac_input(seq,dir,e.iv,e.ciphertext); return {seq,e.iv,e.ciphertext,compute_hmac(mk,m)}; }
std::vector<uint8_t> secure_decrypt(const Key32& ak,const Key32& mk,uint64_t seq,uint8_t dir,const SecurePacket& p) { if(p.sequence_number!=seq)throw std::runtime_error("Unexpected sequence number"); auto m=mac_input(seq,dir,p.iv,p.ciphertext); if(!verify_hmac(mk,m,p.tag))throw std::runtime_error("Packet authentication failed"); return aes_decrypt(ak,{p.iv,p.ciphertext}); }
