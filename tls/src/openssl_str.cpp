#include "nio/tls/details/openssl_str.hpp"

#include <format>

#include <openssl/err.h>
#include <openssl/ssl.h>

namespace nio::tls::details
{

std::string ssl_error_to_str(int err)
{
    std::string res;
    switch (err) {
        case SSL_ERROR_NONE:
            res = "SSL_ERROR_NONE";
            break;
        case SSL_ERROR_SSL:
            res = "SSL_ERROR_SSL";
            break;
        case SSL_ERROR_WANT_READ:
            res = "SSL_ERROR_WANT_READ";
            break;
        case SSL_ERROR_WANT_WRITE:
            res = "SSL_ERROR_WANT_WRITE";
            break;
        case SSL_ERROR_WANT_X509_LOOKUP:
            res = "SSL_ERROR_WANT_X509_LOOKUP";
            break;
        case SSL_ERROR_SYSCALL:
            res = "SSL_ERROR_SYSCALL";
            break;
        case SSL_ERROR_ZERO_RETURN:
            res = "SSL_ERROR_ZERO_RETURN";
            break;
        case SSL_ERROR_WANT_CONNECT:
            res = "SSL_ERROR_WANT_CONNECT";
            break;
        case SSL_ERROR_WANT_ACCEPT:
            res = "SSL_ERROR_WANT_ACCEPT";
            break;
        default:
            res = std::format("{:x}", err);
            break;
    }

    // ERR_get_error() drains the error queue of the thread
    while (unsigned long e = ERR_get_error()) {
        char buf[256];
        ERR_error_string_n(e, buf, sizeof(buf));
        res += std::format(" [{}]", buf);
    }
    return res;
}

}
