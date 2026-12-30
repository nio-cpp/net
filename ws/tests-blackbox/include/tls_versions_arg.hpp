#pragma once

#include <stdexcept>
#include <string>
#include <string_view>

#include "nio/tls/tls_settings.hpp"

namespace nio
{

// "1.2", "1.3" or a range "1.2-1.3"
inline tls::tls_versions parse_tls_versions(std::string_view text)
{
    auto version = [&](std::string_view s) {
        if (s == "1.2")
            return tls::tls_version_e::tls1_2;
        if (s == "1.3")
            return tls::tls_version_e::tls1_3;
        throw std::runtime_error("unknown TLS version `" + std::string(text) + "`");
    };

    const auto dash = text.find('-');
    if (dash == std::string_view::npos)
        return { .min = version(text), .max = version(text) };
    return { .min = version(text.substr(0, dash)), .max = version(text.substr(dash + 1)) };
}

}
