# Included by the root CMakeLists.txt of a library. No install rules are provided.
# With NIO_FETCH_DEPENDENCIES the dependencies listed in deps.cmake are downloaded with the helpers of
# nio-cpp/cmake (CPM_nio-cmake_SOURCE points to a local clone of them). Without it the library only calls
# find_package(), and the dependency provider of the project answers, nio libraries included.

# A second copy would fail later on duplicate targets, which does not say what to do
get_property(_nio_added_from GLOBAL PROPERTY NIO_SOURCE_OF_${PROJECT_NAME})
if(_nio_added_from)
    message(FATAL_ERROR "${PROJECT_NAME} is already added from ${_nio_added_from}: a library added before "
        "depends on it. Put ${PROJECT_NAME} before that library, or remove it: it comes as a dependency")
endif()
set_property(GLOBAL PROPERTY NIO_SOURCE_OF_${PROJECT_NAME} "${PROJECT_SOURCE_DIR}")

include(GNUInstallDirs)

function(nio_group_component group component target)
    set_target_properties(${target} PROPERTIES EXPORT_NAME ${component})
endfunction()

function(nio_group_install_package group)
endfunction()

option(NIO_FETCH_DEPENDENCIES "Download the dependencies; OFF: only find_package() them" ON)
if(NOT NIO_FETCH_DEPENDENCIES)
    # the root CMakeLists.txt requires it, and there is nothing to register
    if(NOT COMMAND nio_group_provide)
        function(nio_group_provide package)
        endfunction()
    endif()
    return()
endif()

include(${CMAKE_CURRENT_LIST_DIR}/CPM.cmake)

set(NIO_DEPS_TAG main CACHE STRING "Git tag of the nio libraries")
set(NIO_GITHUB_URL https://github.com/nio-cpp CACHE STRING "Base URL of the nio repositories")

CPMAddPackage(
    NAME nio-cmake
    GIT_REPOSITORY ${NIO_GITHUB_URL}/cmake.git
    GIT_TAG ${NIO_DEPS_TAG}
    DOWNLOAD_ONLY YES
)
include(${nio-cmake_SOURCE_DIR}/nio-cpm.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/deps.cmake)
