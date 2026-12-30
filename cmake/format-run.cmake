# Runs clang-format over the sources; called by the format and format-check targets (cmake/format.cmake)
# and directly, without configuring the project:
#
#   cmake -DMODE=format|check [-DNIO_CLANG_FORMAT=<path>] [-DNIO_FORMAT_USE_SYSTEM=ON] -P cmake/format-run.cmake
#
# The sources are taken from the root of the repository, the version from clang-format-version.cmake. With
# NIO_FORMAT_USE_SYSTEM=ON the first clang-format in PATH is used and its version is not checked.
cmake_minimum_required(VERSION 3.19)

include(${CMAKE_CURRENT_LIST_DIR}/clang-format-version.cmake)
set(VERSION ${NIO_CLANG_FORMAT_VERSION})
get_filename_component(SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)

# the same flags as the targets have; an empty NIO_CLANG_FORMAT means "not set": find_program searches PATH
if(NIO_CLANG_FORMAT)
    set(CLANG_FORMAT "${NIO_CLANG_FORMAT}")
elseif(NIO_FORMAT_USE_SYSTEM)
    find_program(CLANG_FORMAT NAMES clang-format)
else()
    find_program(CLANG_FORMAT NAMES nio-clang-format clang-format-${VERSION} clang-format)
endif()
if(NOT CLANG_FORMAT)
    if(NIO_FORMAT_USE_SYSTEM)
        message(FATAL_ERROR "clang-format is not found in PATH")
    endif()
    message(FATAL_ERROR "clang-format-${VERSION} is not found. The binaries for all the platforms: "
        "the clang-format-static project (docs/install.md). The system one: -DNIO_FORMAT_USE_SYSTEM=ON")
endif()

execute_process(COMMAND "${CLANG_FORMAT}" --version OUTPUT_VARIABLE version_output COMMAND_ERROR_IS_FATAL ANY)
string(STRIP "${version_output}" version_output)
if(NIO_FORMAT_USE_SYSTEM)
    message(STATUS "The system clang-format, its version is not checked: ${version_output}")
else()
    # only the major version: patch releases hardly change the formatting
    string(REGEX MATCH "version[ ]([0-9]+)\\." matched "${version_output}")
    if(NOT matched OR NOT CMAKE_MATCH_1 EQUAL VERSION)
        message(FATAL_ERROR "clang-format ${VERSION} is needed, but ${CLANG_FORMAT} is: ${version_output}. The system one: -DNIO_FORMAT_USE_SYSTEM=ON")
    endif()
endif()

file(GLOB_RECURSE files RELATIVE "${SOURCE_DIR}"
    "${SOURCE_DIR}/*.c" "${SOURCE_DIR}/*.cpp" "${SOURCE_DIR}/*.h" "${SOURCE_DIR}/*.hpp")
# build directories are in the root, so only the top-level names are matched
list(FILTER files EXCLUDE REGEX "^([^/]*build[^/]*|\\.git|\\.cache)/")
list(SORT files)
list(LENGTH files total)

if(MODE STREQUAL "check")
    set(arguments --dry-run --Werror)
    message(STATUS "Checking the formatting: ${total} files")
elseif(MODE STREQUAL "format")
    set(arguments -i)
    message(STATUS "Formatting: ${total} files")
else()
    message(FATAL_ERROR "MODE: format or check, got '${MODE}'")
endif()

# A diff is printed for every file that differs; without git, only clang-format's messages.
find_program(GIT NAMES git)

# in batches: the command line is limited to ~32 KB on Windows
set(batch_size 100)
set(broken FALSE)
set(failed_files "")
set(index 0)
while(index LESS total)
    list(SUBLIST files ${index} ${batch_size} batch)
    if(MODE STREQUAL "check" AND GIT)
        # messages are not printed: the diff of every file says more; anything else is printed as it is
        execute_process(COMMAND "${CLANG_FORMAT}" ${arguments} ${batch}
            WORKING_DIRECTORY "${SOURCE_DIR}"
            RESULT_VARIABLE result
            ERROR_VARIABLE errors)
        if(NOT result EQUAL 0)
            set(violation "[^\n:]+:[0-9]+:[0-9]+: error: code should be clang-formatted")
            string(REGEX MATCHALL "(^|\n)${violation}" hits "${errors}")
            foreach(hit IN LISTS hits)
                string(REGEX REPLACE "^\n?([^:]+):.*$" "\\1" name "${hit}")
                list(APPEND failed_files "${name}")
            endforeach()
            # a violation says nothing about the other errors of the batch, e.g. a broken .clang-format
            string(REGEX REPLACE "(^|\n)${violation}[^\n]*" "" others "${errors}")
            if(NOT hits OR others MATCHES "(^|\n)([^\n:]+:[0-9]+:[0-9]+: error: |Error reading )")
                message("${errors}")
                set(broken TRUE)
            endif()
        endif()
    else()
        execute_process(COMMAND "${CLANG_FORMAT}" ${arguments} ${batch}
            WORKING_DIRECTORY "${SOURCE_DIR}"
            RESULT_VARIABLE result)
        if(NOT result EQUAL 0)
            if(MODE STREQUAL "format")
                set(broken TRUE)
            else()
                set(failed_files "?")
            endif()
        endif()
    endif()
    math(EXPR index "${index} + ${batch_size}")
endwhile()

list(REMOVE_DUPLICATES failed_files)
foreach(name IN LISTS failed_files)
    if(GIT AND NOT name STREQUAL "?")
        # the diff goes straight to the output: git colours it only for a terminal, not for a log
        execute_process(COMMAND "${CMAKE_COMMAND}" -E echo "--- ${name}")
        execute_process(COMMAND "${CLANG_FORMAT}" "${name}"
            COMMAND "${GIT}" --no-pager diff --no-ext-diff --no-index --color=auto -- "${name}" -
            WORKING_DIRECTORY "${SOURCE_DIR}")
    endif()
endforeach()

if(broken)
    message(FATAL_ERROR "clang-format failed")
endif()
if(failed_files)
    message(FATAL_ERROR "The formatting differs: run the format target")
endif()
