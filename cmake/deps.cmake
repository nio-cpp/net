# The direct dependencies of this repository, their sources and versions are in nio-cpp/cmake.

nio_require(openssl core io)

if(NIO_ENABLE_TESTING)
    # tests-blackbox use the json library
    nio_require(formats googletest)
endif()
