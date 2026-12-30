# Module tls of the net group (nio::net::tls)
#   include:   nio/tls/
#   namespace: nio::tls
# OpenSSL-based TLS transport over io::socket, settings and trusted certificate store.
add_library(nio-tls
    src/openssl_str.cpp
    src/tls_settings.cpp
    src/tls_transport.cpp
    src/trust_store.cpp
)
add_library(nio::net::tls ALIAS nio-tls)

target_include_directories(nio-tls PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(nio-tls PUBLIC nio::io nio::core::base OpenSSL::SSL OpenSSL::Crypto)
target_compile_options(nio-tls PRIVATE -Wall -Wextra -Werror)
set_target_properties(nio-tls PROPERTIES
    OUTPUT_NAME nio-tls
    VERSION 1.0.0
    SOVERSION 1
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

nio_group_component(net tls nio-tls INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include DEPENDS OpenSSL "nio-core COMPONENTS base" nio-io)

if(NIO_ENABLE_TESTING)
    add_subdirectory(tests)
endif()
