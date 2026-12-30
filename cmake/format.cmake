# The format and format-check targets: the sources are formatted by the pinned version of clang-format.
#
#   cmake --build build --target format          # reformat
#   cmake --build build --target format-check    # only check
#
# Without configuring the project (CI, hooks) the script does the same:
#   cmake -DMODE=check -P cmake/format-run.cmake
#
# The version is pinned by its major number, see clang-format-version.cmake: clang-format-<version> (named so that a
# system package does not shadow it) or a clang-format of the same major version is needed. If it is not found or
# the version differs, the targets fail with a message; building the library is not affected.
# NOTE: the binaries for all the platforms: the clang-format-static project
set(NIO_FORMAT_USE_SYSTEM OFF CACHE BOOL "Use the clang-format first in PATH for format and format-check, its version is not checked")
set(NIO_CLANG_FORMAT "" CACHE FILEPATH "Path to clang-format for format and format-check (by default searched in PATH)")

foreach(mode IN ITEMS format check)
    if(mode STREQUAL "format")
        set(target format)
    else()
        set(target format-check)
    endif()
    add_custom_target(${target}
        COMMAND ${CMAKE_COMMAND}
            -DMODE=${mode}
            -DNIO_CLANG_FORMAT=${NIO_CLANG_FORMAT}
            -DNIO_FORMAT_USE_SYSTEM=${NIO_FORMAT_USE_SYSTEM}
            -P ${CMAKE_CURRENT_LIST_DIR}/format-run.cmake
        USES_TERMINAL
        VERBATIM)
endforeach()
