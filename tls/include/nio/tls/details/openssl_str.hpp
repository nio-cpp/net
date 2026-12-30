#pragma once

#include <string>

namespace nio::tls::details
{

// The result of SSL_get_error() and the OpenSSL error queue as a string
std::string ssl_error_to_str(int err);

}
