# wine looks for the DLLs a Windows binary imports next to the exe first,
# without them the binary fails with STATUS_DLL_NOT_FOUND (exit code 53).
# Sources of the DLLs:
#   NIO_RUNTIME_DLL_DIRS  bindirs of the dependencies, set by the package recipe
#   WINEPATH                Windows-style directories separated by ";" (man wine),
#                           e.g. the mingw sysroot bin with libstdc++-6.dll and libssp-0.dll;
#                           read only with NIO_ENABLE_WINE_SETUP
function(nio_copy_runtime_dlls target)
    if(NOT WIN32)
        return()
    endif()

    set(dll_dirs ${NIO_RUNTIME_DLL_DIRS})
    set(winepath "")
    if(NIO_ENABLE_WINE_SETUP)
        set(winepath $ENV{WINEPATH})
    endif()
    foreach(wine_dir ${winepath})
        # wine maps drive Z: to the host root /
        string(REPLACE "\\" "/" wine_dir "${wine_dir}")
        string(REGEX REPLACE "^[Zz]:" "" wine_dir "${wine_dir}")
        list(APPEND dll_dirs ${wine_dir})
    endforeach()
    list(REMOVE_DUPLICATES dll_dirs)

    set(dlls "")
    foreach(dll_dir ${dll_dirs})
        if(IS_DIRECTORY ${dll_dir})
            file(GLOB dir_dlls ${dll_dir}/*.dll)
            list(APPEND dlls ${dir_dlls})
        endif()
    endforeach()

    if(dlls)
        # one copy per directory: the targets of a directory build in parallel and would write the same files at once
        string(MD5 dir_hash ${CMAKE_CURRENT_BINARY_DIR})
        set(copy_target nio-runtime-dlls-${dir_hash})
        if(NOT TARGET ${copy_target})
            add_custom_target(${copy_target}
                COMMAND ${CMAKE_COMMAND} -E copy_if_different ${dlls} $<TARGET_FILE_DIR:${target}>
            )
        endif()
        add_dependencies(${target} ${copy_target})
    endif()
endfunction()
