#pragma once

#include <nio/core/error.hpp>

namespace nio::tls
{

// What tls throws: a settings or a context that OpenSSL refuses (a bad PEM, an unknown group or cipher suite)
struct error : core::error
{
    using core::error::error;
};

}
