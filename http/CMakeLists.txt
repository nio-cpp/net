# Module http of the net group (nio::net::http)
#   include:   nio/http/
#   namespace: nio::http
# HTTP/1.1 parsing and serialization (requests, responses, headers). Header-only.
add_library(nio-http INTERFACE)
add_library(nio::net::http ALIAS nio-http)

target_include_directories(nio-http INTERFACE $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>)
target_link_libraries(nio-http INTERFACE nio::core::base)
target_compile_features(nio-http INTERFACE cxx_std_23)

nio_group_component(net http nio-http INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/include
    DEPENDS "nio-core COMPONENTS base")

if(NIO_ENABLE_TESTING)
    add_subdirectory(tests)
endif()
