# Module wg of the net group (nio::net::wg)
#   include:   nio/wg/
#   namespace: nio::wg
# WireGuard client over UDP (io::executor, io::udp_socket).

add_library(nio-wg
    src/client.cpp
    src/consts.cpp
    src/crypto.cpp
    src/handshake.cpp
    src/keys.cpp
    src/messages.cpp
    src/session.cpp
    src/tunnel.cpp
)
add_library(nio::net::wg ALIAS nio-wg)

target_include_directories(nio-wg PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(nio-wg PUBLIC nio::io nio::core::base OpenSSL::Crypto)
target_compile_options(nio-wg PRIVATE -Wall -Wextra -Werror)
set_target_properties(nio-wg PROPERTIES
    OUTPUT_NAME nio-wg
    VERSION 1.0.0
    SOVERSION 1
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

nio_group_component(net wg nio-wg INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include DEPENDS OpenSSL "nio-core COMPONENTS base" nio-io)

if(NIO_ENABLE_TESTING)
    add_subdirectory(tests)
    if(NIO_ENABLE_BLACKBOX)
        add_subdirectory(tests-blackbox)
    endif()
endif()
