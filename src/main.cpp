#include "handshake.hpp"
#include "packet.hpp"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <cerrno>
#include <atomic>
#include <algorithm>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include <limits>

namespace {
constexpr uint16_t PORT=5555; constexpr uint32_t MAX_FRAME=1024*1024;
bool send_all(int fd,const void* ptr,size_t n){auto p=static_cast<const uint8_t*>(ptr);while(n){ssize_t k=send(fd,p,n,MSG_NOSIGNAL);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=static_cast<size_t>(k);}return true;}
bool recv_all(int fd,void* ptr,size_t n){auto p=static_cast<uint8_t*>(ptr);while(n){ssize_t k=recv(fd,p,n,0);if(k<0&&errno==EINTR)continue;if(k<=0)return false;p+=k;n-=static_cast<size_t>(k);}return true;}
std::vector<uint8_t> serialize(const SecurePacket&p){std::vector<uint8_t>d;d.reserve(56+p.ciphertext.size());for(int i=7;i>=0;--i)d.push_back(static_cast<uint8_t>(p.sequence_number>>(i*8)));d.insert(d.end(),p.iv.begin(),p.iv.end());d.insert(d.end(),p.ciphertext.begin(),p.ciphertext.end());d.insert(d.end(),p.tag.begin(),p.tag.end());return d;}
SecurePacket deserialize(const std::vector<uint8_t>&d){if(d.size()<72)throw std::runtime_error("Short packet");size_t clen=d.size()-56;if(clen==0||clen%16)throw std::runtime_error("Invalid ciphertext size");SecurePacket p{};for(int i=0;i<8;++i)p.sequence_number=(p.sequence_number<<8)|d[i];std::copy_n(d.begin()+8,16,p.iv.begin());p.ciphertext.assign(d.begin()+24,d.end()-32);std::copy_n(d.end()-32,32,p.tag.begin());return p;}
bool send_packet(int fd,const SecurePacket&p){auto d=serialize(p);if(d.size()>MAX_FRAME)return false;uint32_t n=htonl(static_cast<uint32_t>(d.size()));return send_all(fd,&n,4)&&send_all(fd,d.data(),d.size());}
bool recv_packet(int fd,SecurePacket&p){uint32_t net=0;if(!recv_all(fd,&net,4))return false;uint32_t n=ntohl(net);if(n<72||n>MAX_FRAME)return false;std::vector<uint8_t>d(n);if(!recv_all(fd,d.data(),d.size()))return false;try{p=deserialize(d);return true;}catch(...){return false;}}
int server_socket(){int s=socket(AF_INET,SOCK_STREAM,0);if(s<0)throw std::runtime_error("socket failed");int one=1;setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(PORT);a.sin_addr.s_addr=htonl(INADDR_ANY);if(bind(s,reinterpret_cast<sockaddr*>(&a),sizeof(a))<0||listen(s,1)<0){close(s);throw std::runtime_error("bind/listen failed");}std::cout<<"Listening on port "<<PORT<<"...\n";int c=accept(s,nullptr,nullptr);close(s);if(c<0)throw std::runtime_error("accept failed");return c;}
int client_socket(const char*ip){int s=socket(AF_INET,SOCK_STREAM,0);if(s<0)throw std::runtime_error("socket failed");sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(PORT);if(inet_pton(AF_INET,ip,&a.sin_addr)!=1){close(s);throw std::runtime_error("Invalid IPv4 address");}if(connect(s,reinterpret_cast<sockaddr*>(&a),sizeof(a))<0){close(s);throw std::runtime_error("connect failed");}return s;}
void chat(int fd,const SessionKeys&k,bool server){std::atomic<bool> done{false};
    std::thread receiver([&]{uint64_t seq=0;uint8_t dir=server?0:1;const Key32&ak=server?k.c2s_aes:k.s2c_aes;const Key32&mk=server?k.c2s_hmac:k.s2c_hmac;while(!done){SecurePacket p;if(!recv_packet(fd,p)){std::cout<<"\nPeer disconnected.\n";break;}try{auto plain=secure_decrypt(ak,mk,seq,dir,p);std::cout<<"\nPeer: "<<std::string(plain.begin(),plain.end())<<"\n> "<<std::flush;if(seq==UINT64_MAX)break;++seq;}catch(const std::exception&e){std::cerr<<"\nRejected packet: "<<e.what()<<"\n";break;}}done=true;});
    uint64_t seq=0;uint8_t dir=server?1:0;const Key32&ak=server?k.s2c_aes:k.c2s_aes;const Key32&mk=server?k.s2c_hmac:k.c2s_hmac;std::string line;
    while(!done){std::cout<<"> "<<std::flush;if(!std::getline(std::cin,line)||line=="/quit")break;if(seq==UINT64_MAX)break;std::vector<uint8_t>plain(line.begin(),line.end());try{if(!send_packet(fd,secure_encrypt(ak,mk,seq,dir,plain))){std::cerr<<"Send failed\n";break;}++seq;}catch(const std::exception&e){std::cerr<<e.what()<<"\n";break;}}
    done=true;shutdown(fd,SHUT_RDWR);if(receiver.joinable())receiver.join();
}
void print_psk(){auto k=generate_psk();static const char*x="0123456789abcdef";for(auto b:k)std::cout<<x[b>>4]<<x[b&15];std::cout<<"\n";}
}
int main(int argc,char**argv){try{
    if(argc==2&&std::string(argv[1])=="--gen-psk"){print_psk();return 0;}
    if(argc<3){std::cerr<<"Usage:\n  "<<argv[0]<<" --gen-psk\n  "<<argv[0]<<" server <64-char-PSK-hex>\n  "<<argv[0]<<" client <server-ip> <64-char-PSK-hex>\n";return 2;}
    bool server=std::string(argv[1])=="server";if(!server&&std::string(argv[1])!="client")throw std::runtime_error("Mode must be server or client");
    const char*psk_arg=server?argv[2]:(argc>=4?argv[3]:nullptr);if(!psk_arg)throw std::runtime_error("Client mode requires server IP and PSK");Key32 psk=parse_psk_hex(psk_arg);
    int fd=server?server_socket():client_socket(argv[2]);std::cout<<"TCP connected. Performing authenticated X25519 handshake...\n";
    try{SessionKeys keys=perform_handshake(fd,server,psk);std::cout<<"Handshake authenticated. Secure chat ready. Type /quit to exit.\n";chat(fd,keys,server);}catch(...){close(fd);throw;}close(fd);return 0;
}catch(const std::exception&e){std::cerr<<"Error: "<<e.what()<<"\n";return 1;}}
