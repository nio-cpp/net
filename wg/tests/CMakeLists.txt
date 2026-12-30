add_executable(nio-wg-tests
    ${CMAKE_CURRENT_LIST_DIR}/test_consts.cpp
    ${CMAKE_CURRENT_LIST_DIR}/test_crypto.cpp
    ${CMAKE_CURRENT_LIST_DIR}/test_handshake.cpp
    ${CMAKE_CURRENT_LIST_DIR}/test_keys.cpp
    ${CMAKE_CURRENT_LIST_DIR}/test_messages.cpp
    ${CMAKE_CURRENT_LIST_DIR}/test_session.cpp
    ${CMAKE_CURRENT_LIST_DIR}/test_tunnel.cpp
)
target_compile_options(nio-wg-tests PRIVATE -Wall -Wextra -Werror)
target_include_directories(nio-wg-tests PRIVATE ${CMAKE_CURRENT_LIST_DIR}/include)
target_link_libraries(nio-wg-tests PUBLIC nio::net::wg GTest::gtest GTest::gtest_main)
set_target_properties(nio-wg-tests PROPERTIES CXX_STANDARD 23 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
add_test(NAME nio-wg-tests COMMAND nio-wg-tests)
if(CMAKE_CROSSCOMPILING_EMULATOR MATCHES "wine")
    # a fresh WINEPREFIX has no registry entry of the default crypto provider (RAND_bytes: entropy source strength too weak)
    set_tests_properties(nio-wg-tests PROPERTIES FIXTURES_REQUIRED nio-net-wine-prefix)
endif()
nio_copy_runtime_dlls(nio-wg-tests)
