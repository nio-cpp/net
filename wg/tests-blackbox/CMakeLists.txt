find_package(nio-core REQUIRED COMPONENTS cli)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
find_program(GO_EXECUTABLE go REQUIRED)

# a functional-<name> binary for every tests-blackbox/<name>/main.cpp
file(GLOB functional_dirs LIST_DIRECTORIES true ${CMAKE_CURRENT_SOURCE_DIR}/*)
set(functional_targets)
foreach(dir ${functional_dirs})
    if(EXISTS ${dir}/main.cpp)
        get_filename_component(test_name ${dir} NAME)
        set(target_name functional-${test_name})
        add_executable(${target_name} ${dir}/main.cpp)
        target_link_libraries(${target_name} PUBLIC nio::net::wg nio::core::cli)
        target_include_directories(${target_name} PUBLIC ${dir} ${CMAKE_CURRENT_SOURCE_DIR}/include)
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Werror)
        set_target_properties(${target_name} PROPERTIES
            CXX_STANDARD 23
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
        )
        list(APPEND functional_targets ${target_name})
    endif()
endforeach()

# The peer: wireguard-go over gVisor's netstack (server/main.go). Go keeps its modules and cache in the home, out of
# the source tree: the module cache is read-only, and %check edits every C/C++ file under the sources before PVS.
# GOTOOLCHAIN=local: never download another Go
set(wg_test_server ${CMAKE_CURRENT_BINARY_DIR}/server/wg-test-server)
file(GLOB server_sources ${CMAKE_CURRENT_SOURCE_DIR}/server/*.go ${CMAKE_CURRENT_SOURCE_DIR}/server/go.mod ${CMAKE_CURRENT_SOURCE_DIR}/server/go.sum)

# The modules: vendor/ of nio-wg-go-deps when it is installed (a build without network), else from the network.
# vendor/ has to lie next to go.mod, so the peer builds from a copy of its sources in the build tree
set(NIO_WG_GO_VENDOR /usr/share/nio-wg-go-deps/vendor CACHE PATH "vendor/ of the Go modules of the blackbox peer")
if(EXISTS ${NIO_WG_GO_VENDOR}/modules.txt)
    message(STATUS "[nio-wg] Go modules of the blackbox peer: ${NIO_WG_GO_VENDOR}")
    set(server_build_dir ${CMAKE_CURRENT_BINARY_DIR}/server/src)
    add_custom_command(
        OUTPUT ${wg_test_server}
        COMMAND ${CMAKE_COMMAND} -E rm -rf ${server_build_dir}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${server_build_dir}
        COMMAND ${CMAKE_COMMAND} -E copy ${server_sources} ${server_build_dir}
        COMMAND ${CMAKE_COMMAND} -E create_symlink ${NIO_WG_GO_VENDOR} ${server_build_dir}/vendor
        COMMAND ${CMAKE_COMMAND} -E env
            GOTOOLCHAIN=local
            GOFLAGS=-mod=vendor
            GOPROXY=off
            ${GO_EXECUTABLE} -C ${server_build_dir} build -o ${wg_test_server} .
        DEPENDS ${server_sources} ${NIO_WG_GO_VENDOR}/modules.txt
        COMMENT "Building the wireguard-go peer for the blackbox tests"
    )
else()
    message(STATUS "[nio-wg] Go modules of the blackbox peer: the network")
    add_custom_command(
        OUTPUT ${wg_test_server}
        COMMAND ${CMAKE_COMMAND} -E env
            GOTOOLCHAIN=local
            GOFLAGS=-mod=readonly
            ${GO_EXECUTABLE} build -o ${wg_test_server} .
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/server
        DEPENDS ${server_sources}
        COMMENT "Building the wireguard-go peer for the blackbox tests"
    )
endif()
add_custom_target(wg-test-server ALL DEPENDS ${wg_test_server})

add_test(
    NAME nio-wg-functional
    COMMAND ${Python3_EXECUTABLE} -m pytest
        ${CMAKE_CURRENT_SOURCE_DIR}
        --binaries-dir=${CMAKE_CURRENT_BINARY_DIR}
        --server=${wg_test_server}
        -v
        --tb=short
        --no-header
        -p no:cacheprovider
)
set_tests_properties(nio-wg-functional PROPERTIES TIMEOUT 600)
