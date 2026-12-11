cmake_minimum_required(VERSION 3.16)
project(SecureChat LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS Crypto)
find_package(Threads REQUIRED)

add_library(securechat_crypto
    src/aes.cpp
    src/dh.cpp
    src/hashing.cpp
    src/hmac.cpp
    src/kdf.cpp
    src/packet.cpp
    src/handshake.cpp
)
target_include_directories(securechat_crypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(securechat_crypto PUBLIC OpenSSL::Crypto Threads::Threads)
target_compile_options(securechat_crypto PRIVATE -Wall -Wextra -Wpedantic)

add_executable(secure-chat src/main.cpp)
target_link_libraries(secure-chat PRIVATE securechat_crypto)
target_compile_options(secure-chat PRIVATE -Wall -Wextra -Wpedantic)

include(CTest)
if(BUILD_TESTING)
    add_executable(securechat-tests tests/crypto_tests.cpp)
    target_link_libraries(securechat-tests PRIVATE securechat_crypto)
    target_compile_options(securechat-tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME crypto-tests COMMAND securechat-tests)
endif()
