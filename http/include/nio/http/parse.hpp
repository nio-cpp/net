#pragma once

#include <algorithm>
#include <charconv>
#include <optional>
#include <vector>

#include <nio/core/scope_exit.hpp>

#include "nio/http/utils.hpp"

/*
Parsing in place: the views point into the parsed data. Nothing throws: a malformed message is errc::invalid, one that
has not all arrived yet is errc::incomplete_*, to be parsed again from the start with more data
*/
namespace nio::http
{

namespace details
{
    inline std::optional<std::string_view> take_line(std::string_view& data)
    {
        const std::size_t end = data.find("\r\n");
        if (end == data.npos)
            return std::nullopt;
        std::string_view line = data.substr(0, end);
        data.remove_prefix(end + 2);
        return line;
    }

    // nullopt unless all of `text` is the number
    inline std::optional<std::size_t> to_number(std::string_view text, int base = 10)
    {
        if (text.empty())
            return std::nullopt;
        std::size_t value = 0;
        auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value, base);
        if (ec != std::errc {} || end != text.data() + text.size())
            return std::nullopt;
        return value;
    }

    /*
    RFC 9110 5.3: https://www.rfc-editor.org/rfc/rfc9110#section-5.3
    a field that is not a list must not be repeated: two Host, Content-Length or Transfer-Encoding make the message
    ambiguous (request smuggling). Any other repeated field keeps its first value, lists are not combined here
    */
    inline bool repeat_is_invalid(std::string_view key)
    {
        return core::iequals(key, hdr_host) || core::iequals(key, hdr_content_length) || core::iequals(key, hdr_transfer_encoding);
    }
}

inline errc parse_headers_inplace(std::string_view& data, headers_view_t& headers)
{
    for (;;) {
        std::optional<std::string_view> line = details::take_line(data);
        if (!line)
            return errc::incomplete_headers;
        if (line->empty())
            return errc::ok;

        const std::size_t separator = line->find(':');
        if (separator == line->npos)
            return errc::invalid;
        std::string_view key = line->substr(0, separator);
        // RFC 9112 5.1: https://www.rfc-editor.org/rfc/rfc9112#section-5.1
        // no whitespace before the colon, and none before the name: obsolete line folding is refused
        if (!is_valid_header_key(key))
            return errc::invalid;

        auto [it, emplaced] = headers.try_emplace(key, trim_header_value(line->substr(separator + 1)));
        if (!emplaced && details::repeat_is_invalid(key))
            return errc::invalid;
    }
}

inline errc parse_request_line_inplace(std::string_view& data, request_view& request)
{
    std::optional<std::string_view> line = details::take_line(data);
    if (!line)
        return errc::incomplete_start_line;

    const std::size_t method_end = line->find(' ');
    if (method_end == line->npos)
        return errc::invalid;
    std::optional<method_e> method = parse_method(line->substr(0, method_end));
    if (!method)
        return errc::invalid;
    request.method = *method;
    line->remove_prefix(method_end + 1);

    const std::size_t target_end = line->find(' ');
    if (target_end == line->npos)
        return errc::invalid;
    request.path = line->substr(0, target_end);
    if (request.path.empty())
        return errc::invalid;
    line->remove_prefix(target_end + 1);

    if (*line != http1_1)
        return errc::invalid;
    return errc::ok;
}

inline errc parse_status_line_inplace(std::string_view& data, response_view& response)
{
    std::optional<std::string_view> line = details::take_line(data);
    if (!line)
        return errc::incomplete_start_line;

    const std::size_t version_end = line->find(' ');
    if (version_end == line->npos)
        return errc::invalid;
    if (line->substr(0, version_end) != http1_1)
        return errc::invalid;
    line->remove_prefix(version_end + 1);

    // RFC 9112 4: https://www.rfc-editor.org/rfc/rfc9112#section-4
    // the reason phrase may be empty; a client should accept the status line without the space before it
    const std::size_t code_end = std::min(line->find(' '), line->size());
    std::optional<std::size_t> code = details::to_number(line->substr(0, code_end));
    if (code_end != 3 || !code || *code < 100)
        return errc::invalid;
    response.code = *code;
    response.reason_phrase = line->substr(std::min(code_end + 1, line->size()));
    return errc::ok;
}

// Neither Content-Length nor chunked: no body
inline errc parse_body(headers_view_t& headers, std::vector<std::string_view>& body, std::string_view& data)
{
    auto it_cont_length = headers.find(hdr_content_length);
    auto it_cont_transf_enc = headers.find(hdr_transfer_encoding);

    // RFC 9112 6.3: https://www.rfc-editor.org/rfc/rfc9112#section-6.3
    // both of them may be a request smuggling attempt: the message is refused
    if (it_cont_length != headers.end() && it_cont_transf_enc != headers.end())
        return errc::invalid;

    if (it_cont_length != headers.end()) {
        std::optional<std::size_t> body_size = details::to_number(it_cont_length->second);
        if (!body_size)
            return errc::invalid;
        if (data.size() < *body_size)
            return errc::incomplete_body;
        body.emplace_back(data.substr(0, *body_size));
        data.remove_prefix(*body_size);
        return errc::ok;
    }

    if (it_cont_transf_enc == headers.end())
        return errc::ok;

    // no coding but chunked is decoded here
    if (!core::iequals(it_cont_transf_enc->second, "chunked"))
        return errc::invalid;

    // RFC 9112 7.1: https://www.rfc-editor.org/rfc/rfc9112#section-7.1
    // a chunk is its size in hex with optional extensions, CRLF, exactly that many bytes, CRLF; the size 0 ends the body
    for (;;) {
        std::optional<std::string_view> size_line = details::take_line(data);
        if (!size_line)
            return errc::incomplete_transfer_body;
        std::optional<std::size_t> part_size = details::to_number(trim_header_value(size_line->substr(0, size_line->find(';'))), 16);
        if (!part_size)
            return errc::invalid;
        if (*part_size == 0)
            break;

        // the size may be up to SIZE_MAX: compared without adding to it
        if (data.size() < 2 || data.size() - 2 < *part_size)
            return errc::incomplete_transfer_body;
        if (data.substr(*part_size, 2) != "\r\n")
            return errc::invalid;
        body.emplace_back(data.substr(0, *part_size));
        data.remove_prefix(*part_size + 2);
    }

    // the trailer fields, then the empty line
    const errc trailers = parse_headers_inplace(data, headers);
    if (trailers == errc::incomplete_headers)
        return errc::incomplete_trailer_headers;
    return trailers;
}

inline void parse_request_inplace(std::string_view data, std::size_t& consumed, request_view& request, errc& ec)
{
    std::size_t orig_size = data.size();

    NIO_ON_SCOPE_EXIT
    {
        if (ec == errc::ok) {
            consumed = orig_size - data.size();
        } else {
            request = {};
            consumed = 0;
        }
    };

    request = {};

    ec = parse_request_line_inplace(data, request);
    if (ec != errc::ok)
        return;

    ec = parse_headers_inplace(data, request.headers);
    if (ec != errc::ok)
        return;

    ec = parse_body(request.headers, request.body, data);
}

/*
NOTE: not for a response to HEAD: its Content-Length would be taken for a body that never comes

RFC 9112 6.3: https://www.rfc-editor.org/rfc/rfc9112#section-6.3
without Content-Length and chunked the body lasts until the connection closes, so it is left empty here
*/
inline void parse_response_inplace(std::string_view data, std::size_t& consumed, response_view& response, errc& ec)
{
    std::size_t orig_size = data.size();

    NIO_ON_SCOPE_EXIT
    {
        if (ec == errc::ok) {
            consumed = orig_size - data.size();
        } else {
            response = {};
            consumed = 0;
        }
    };

    response = {};

    ec = parse_status_line_inplace(data, response);
    if (ec != errc::ok)
        return;

    ec = parse_headers_inplace(data, response.headers);
    if (ec != errc::ok)
        return;

    // RFC 9112 6.3: https://www.rfc-editor.org/rfc/rfc9112#section-6.3
    // 1xx, 204 and 304 have no body whatever the fields say
    if (response.code < 200 || response.code == 204 || response.code == 304)
        return;

    ec = parse_body(response.headers, response.body, data);
}

}
