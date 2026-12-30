find_package(nio-core REQUIRED COMPONENTS cli)
find_package(nio-formats REQUIRED COMPONENTS json)
find_package(Python3 COMPONENTS Interpreter REQUIRED)

# Build a binary for each tests-blackbox/*/main.cpp folder
file(GLOB functional_dirs LIST_DIRECTORIES true
    ${CMAKE_CURRENT_SOURCE_DIR}/*)

foreach(dir ${functional_dirs})
    if(EXISTS ${dir}/main.cpp)
        get_filename_component(test_name ${dir} NAME)
        set(target_name functional-${test_name})

        add_executable(${target_name} ${dir}/main.cpp)
        target_link_libraries(${target_name} PUBLIC
            nio::net::ws nio::core::cli nio::formats::json)
        if(MINGW)
            # std::print/std::println (<print>) pulls in std::vprint_unicode,
            # whose terminal output implementation (__open_terminal,
            # __write_to_terminal) lives in libstdc++exp.a in GCC 14 mingw-w64,
            # not in libstdc++.a
            target_link_libraries(${target_name} PUBLIC stdc++exp)
        endif()
        target_include_directories(${target_name} PUBLIC
            ${dir}
            ${CMAKE_CURRENT_SOURCE_DIR}/include
        )
        set_target_properties(${target_name} PROPERTIES
            CXX_STANDARD 23
            CXX_STANDARD_REQUIRED ON
            CXX_EXTENSIONS OFF
        )
        nio_copy_runtime_dlls(${target_name})
    endif()
endforeach()

# Windows binaries built by a mingw cross-compiler cannot be run
# directly on a Linux/macOS build host: they have to be run through an emulator
# (CMAKE_CROSSCOMPILING_EMULATOR, usually wine) that CMake passes through
# the toolchain file. pytest itself always runs with the host's native interpreter,
# only the launch of the functional-* binaries has to be wrapped in the emulator.
# TODO: the macOS runner has no pytest, so the functional tests are off there until it is installed
if(NOT APPLE)
add_test(
    NAME nio-ws-functional
    # -B and no:cacheprovider keep __pycache__ and .pytest_cache out of the source tree:
    # tests-blackbox/ is packed with the sources, so a stray file there changes them
    COMMAND ${Python3_EXECUTABLE} -B -m pytest -p no:cacheprovider
        ${CMAKE_CURRENT_SOURCE_DIR}
        --binaries-dir=$<TARGET_FILE_DIR:functional-calc>
        --exe-suffix=${CMAKE_EXECUTABLE_SUFFIX}
        --emulator=${CMAKE_CROSSCOMPILING_EMULATOR}
        --test-timeout=20
        -v
        --tb=short
        --no-header
        --log-level=INFO
)
endif()

if(NOT APPLE)
set_tests_properties(nio-ws-functional PROPERTIES TIMEOUT 600)
if(CMAKE_CROSSCOMPILING_EMULATOR MATCHES "wine")
    # the prepared WINEPREFIX (init and regsvr of rsaenh.dll,) is made by the fixture of the group, see the root CMakeLists.txt
    set_tests_properties(nio-ws-functional PROPERTIES FIXTURES_REQUIRED nio-net-wine-prefix)
endif()
endif()
