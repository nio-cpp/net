cmake_minimum_required(VERSION 3.24)

# Group modules are built in one project and find each other by target name. The provider (cmake/group-provider.cmake)
# is needed only for find_package() of modules inside the group. Two modes:
#  - the group is the build root: the provider comes from cmake/group-provider.cmake; it can only be set
#    from CMAKE_PROJECT_TOP_LEVEL_INCLUDES of the first project();
#  - the group is added by the consumer as a subdirectory: the provider and nio_group_provide() come from the consumer.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_LIST_DIR)
    list(APPEND CMAKE_PROJECT_TOP_LEVEL_INCLUDES ${CMAKE_CURRENT_LIST_DIR}/cmake/group-provider.cmake)
endif()

project(nio-net
    DESCRIPTION "Nio network libraries"
    LANGUAGES CXX
)

option(NIO_ENABLE_TESTING "Set to ON to enable building of tests" ${PROJECT_IS_TOP_LEVEL})
option(NIO_ENABLE_INSTALL "Set to ON to enable gnu install" ${PROJECT_IS_TOP_LEVEL})
option(NIO_ENABLE_BLACKBOX "Set to ON to enable the blackbox tests of wg against wireguard-go (needs Go and pytest)" OFF)
option(NIO_ENABLE_WINE_SETUP "Set up wine for the tests: the WINEPREFIX, WINEPATH, WINEDEBUG" ${PROJECT_IS_TOP_LEVEL})

# Order: a module goes after those it depends on (tls, http <- ws; wg separately)
set(NIO_NET_MODULES tls http ws wg)

if(PROJECT_IS_TOP_LEVEL)
    include(cmake/format.cmake)
endif()
include(cmake/nio-group.cmake)
include(cmake/runtime_dlls.cmake)

# Module tests are registered in their directories; so that ctest from the build root sees all of them, include them here
enable_testing()

if(NOT COMMAND nio_group_provide)
    message(FATAL_ERROR "The function nio_group_provide() is not defined: when the group is added as a subdirectory, the dependency provider of the consumer has to define it")
endif()

message(STATUS "[nio-net] NIO_ENABLE_TESTING: ${NIO_ENABLE_TESTING}")

find_package(nio-core REQUIRED COMPONENTS base)
find_package(nio-io REQUIRED)
find_package(OpenSSL REQUIRED)

if(NIO_ENABLE_TESTING)
    find_package(GTest REQUIRED)
    # wine looks for DLLs only next to the exe, and SSL_CTX_new() gets entropy via CryptoAPI: a prepared
    # WINEPREFIX. One fixture per group: all tests that create SSL_CTX and use OpenSSL depend on it
    if(NIO_ENABLE_WINE_SETUP AND CMAKE_CROSSCOMPILING_EMULATOR MATCHES "wine")
        add_test(NAME nio-net-wine-init COMMAND ${CMAKE_CROSSCOMPILING_EMULATOR} wineboot --init)
        add_test(NAME nio-net-wine-regsvr-rsaenh COMMAND ${CMAKE_CROSSCOMPILING_EMULATOR} regsvr32 /s rsaenh.dll)
        set_tests_properties(nio-net-wine-regsvr-rsaenh PROPERTIES DEPENDS nio-net-wine-init)
        set_tests_properties(nio-net-wine-init nio-net-wine-regsvr-rsaenh PROPERTIES FIXTURES_SETUP nio-net-wine-prefix)
    endif()
endif()

foreach(module IN LISTS NIO_NET_MODULES)
    add_subdirectory(${module})
endforeach()

nio_group_install_package(net)

# Group aggregate when built from source: nio::net links everything built (components nio::net::tls, ::http, ::ws, ::wg)
add_library(nio-net-all INTERFACE)
add_library(nio::net ALIAS nio-net-all)
foreach(module IN LISTS NIO_NET_MODULES)
    target_link_libraries(nio-net-all INTERFACE nio::net::${module})
endforeach()
