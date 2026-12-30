# Module ws of the net group (nio::net::ws)
#   include:   nio/ws.hpp, nio/ws/
#   namespace: nio::ws
# WebSocket (RFC 6455): client, server, router.
add_library(nio-ws
    src/basic_client.cpp
    src/basic_server_connection.cpp
    src/client.cpp
    src/router.cpp
    src/server.cpp
    src/server_connection.cpp

    src/impl/client.cpp
    src/impl/connection.cpp
    src/impl/router.cpp
    src/impl/server_connection.cpp
    src/impl/upgrade.cpp

    src/utils/io.cpp
)
add_library(nio::net::ws ALIAS nio-ws)

target_include_directories(nio-ws PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(nio-ws PUBLIC nio::net::tls nio::net::http nio::io nio::core::base)
target_compile_options(nio-ws PRIVATE -Wall -Wextra -Werror)
set_target_properties(nio-ws PROPERTIES
    OUTPUT_NAME nio-ws
    VERSION 1.0.0
    SOVERSION 1
    CXX_STANDARD 23
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

nio_group_component(net ws nio-ws INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include REQUIRES tls http
    DEPENDS "nio-core COMPONENTS base" nio-io)

if(NIO_ENABLE_TESTING)
    add_subdirectory(tests)
    add_subdirectory(tests-blackbox)
endif()
