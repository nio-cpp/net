#pragma once

#include <format>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "nio/core/string/string_switch.hpp"
#include "nio/core/string/utils.hpp"
#include "nio/core/unreachable.hpp"

namespace nio::http
{

// RFC 9110 5.1: https://www.rfc-editor.org/rfc/rfc9110#section-5.1
// a field name is a token: visible characters but the delimiters
inline std::string_view token_chars = "!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
inline std::string_view hdr_content_length = "Content-Length";
inline std::string_view hdr_transfer_encoding = "Transfer-Encoding";
inline std::string_view hdr_host = "Host";
inline std::string_view hdr_connection = "Connection";
inline std::string_view hdr_upgrade = "Upgrade";
inline std::string_view hdr_ws_accept = "Sec-WebSocket-Accept";
inline std::string_view hdr_ws_key = "Sec-WebSocket-Key";
inline std::string_view hdr_ws_version = "Sec-WebSocket-Version";
inline std::string_view hdr_ws_protocol = "Sec-WebSocket-Protocol";
inline std::string_view hdr_origin = "Origin";

inline std::string_view http1_1 = "HTTP/1.1";

enum struct method_e
{
    GET,
    POST,
    PUT,
    DELETE_, // DELETE is a macro of winnt.h
    PATCH,
    HEAD,
    OPTIONS
};

enum struct errc
{
    ok,
    incomplete_start_line,
    incomplete_headers,
    incomplete_body,
    incomplete_transfer_body,
    incomplete_trailer_headers,
    invalid
};

inline std::optional<method_e> parse_method(std::string_view data)
{
    return core::string_switch<std::optional<method_e>>(data)
        .case_("GET", method_e::GET)
        .case_("POST", method_e::POST)
        .case_("PUT", method_e::PUT)
        .case_("DELETE", method_e::DELETE_)
        .case_("PATCH", method_e::PATCH)
        .case_("HEAD", method_e::HEAD)
        .case_("OPTIONS", method_e::OPTIONS)
        .or_default(std::nullopt);
}

inline std::string_view to_string(method_e m)
{
    switch (m) {
        case method_e::GET:
            return "GET";
        case method_e::POST:
            return "POST";
        case method_e::PUT:
            return "PUT";
        case method_e::DELETE_:
            return "DELETE";
        case method_e::PATCH:
            return "PATCH";
        case method_e::HEAD:
            return "HEAD";
        case method_e::OPTIONS:
            return "OPTIONS";
    }
    nio::core::unreachable();
}

inline std::string_view to_string(errc m)
{
#define CASE(X)   \
    case errc::X: \
        return #X

    switch (m) {
        CASE(ok);
        CASE(incomplete_start_line);
        CASE(incomplete_headers);
        CASE(incomplete_body);
        CASE(incomplete_transfer_body);
        CASE(incomplete_trailer_headers);
        CASE(invalid);
    }
#undef CASE
    nio::core::unreachable();
}

}

namespace std
{

template <>
struct formatter<nio::http::method_e> : formatter<string_view>
{
    auto format(nio::http::method_e t, auto& ctx) const -> decltype(ctx.out())
    {
        return std::format_to(ctx.out(), "{}", to_string(t));
    }
};

template <>
struct formatter<nio::http::errc> : formatter<string_view>
{
    auto format(nio::http::errc t, auto& ctx) const -> decltype(ctx.out())
    {
        return std::format_to(ctx.out(), "{}", to_string(t));
    }
};

}

namespace nio::http
{

using headers_view_t = std::map<std::string_view, std::string_view, core::iless>;
using headers_t = std::map<std::string, std::string, core::iless>;

struct request_view
{
    method_e method;
    std::string_view path;
    headers_view_t headers;
    std::vector<std::string_view> body;
};

struct response_view
{
    std::size_t code;
    std::string_view reason_phrase;
    headers_view_t headers;
    std::vector<std::string_view> body;
};

inline std::size_t body_sizeof(const std::vector<std::string_view>& body)
{
    std::size_t result = 0;
    for (auto& part : body) {
        result += part.size();
    }
    return result;
}

namespace details
{
    // The fields and the body as the serializer writes them: Content-Length first, each field with ": " and CRLF
    inline std::size_t fields_and_body_sizeof(const headers_view_t& headers, const std::vector<std::string_view>& body)
    {
        std::size_t size = 0;
        std::size_t body_size = body_sizeof(body);
        if (body_size > 0) {
            size += hdr_content_length.size() + 2 + std::to_string(body_size).length() + 2;
        }
        for (auto& [hdr_k, hdr_v] : headers) {
            size += hdr_k.size() + 2 + hdr_v.size() + 2;
        }
        return size + 2 + body_size;
    }
}

// Exactly what inplace_serialize_request() writes
inline std::size_t request_sizeof(const request_view& req)
{
    std::size_t size = to_string(req.method).size() + 1 + req.path.size() + 1 + http1_1.size() + 2;
    return size + details::fields_and_body_sizeof(req.headers, req.body);
}

// Exactly what inplace_serialize_response() writes
inline std::size_t response_sizeof(const response_view& resp)
{
    std::size_t size = http1_1.size() + 1 + std::to_string(resp.code).size() + 1 + resp.reason_phrase.size() + 2;
    return size + details::fields_and_body_sizeof(resp.headers, resp.body);
}

inline bool is_valid_header_key(std::string_view header_key)
{
    return !header_key.empty() && header_key.find_first_not_of(token_chars) == header_key.npos;
}

inline std::string_view trim_header_value(std::string_view header_value)
{
    if (header_value.empty()) {
        return header_value;
    }

    std::size_t pos_start = header_value.find_first_not_of(" \t");

    if (pos_start == header_value.npos) {
        return {};
    }
    header_value.remove_prefix(pos_start);

    std::size_t pos_end = header_value.find_last_not_of(" \t");
    if (pos_end == header_value.npos) {
        return {};
    }

    return header_value.substr(0, pos_end + 1);
}

}
