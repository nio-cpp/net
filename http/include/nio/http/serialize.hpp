#pragma once

#include <algorithm>
#include <cstring>
#include <span>

#include "nio/core/invariant.hpp"
#include "nio/core/scope_exit.hpp"
#include "nio/http/utils.hpp"

namespace nio::http
{

namespace details
{
    // The length of the body is set by the serializer, so the caller must not set it
    inline bool headers_valid(const headers_view_t& headers)
    {
        if (headers.contains(hdr_content_length) || headers.contains(hdr_transfer_encoding))
            return false;
        return std::ranges::all_of(headers, [](const auto& header) { return is_valid_header_key(header.first); });
    }

    inline bool write(std::span<std::byte>& out_buffer, std::string_view data)
    {
        if (out_buffer.size() < data.size()) {
            return false;
        }

        std::memcpy(out_buffer.data(), data.data(), data.size());
        out_buffer = out_buffer.subspan(data.size());
        return true;
    }
}

inline bool inplace_serialize_request_line(const request_view& req, std::span<std::byte>& out_buffer)
{

    if (!details::write(out_buffer, to_string(req.method))) {
        return false;
    }

    if (!details::write(out_buffer, " ")) {
        return false;
    }

    if (!details::write(out_buffer, req.path)) {
        return false;
    }

    if (!details::write(out_buffer, " ")) {
        return false;
    }

    if (!details::write(out_buffer, http1_1)) {
        return false;
    }

    if (!details::write(out_buffer, "\r\n")) {
        return false;
    }

    return true;
}

inline bool inplace_serialize_status_line(const response_view& resp, std::span<std::byte>& out_buffer)
{

    if (!details::write(out_buffer, http1_1)) {
        return false;
    }

    if (!details::write(out_buffer, " ")) {
        return false;
    }

    if (!details::write(out_buffer, std::to_string(resp.code))) {
        return false;
    }

    if (!details::write(out_buffer, " ")) {
        return false;
    }

    if (!details::write(out_buffer, resp.reason_phrase)) {
        return false;
    }

    if (!details::write(out_buffer, "\r\n")) {
        return false;
    }

    return true;
}

// false: no room for it
inline bool inplace_serialize_header(std::string_view key, std::string_view value, std::span<std::byte>& out_buffer)
{
    if (!details::write(out_buffer, key)) {
        return false;
    }
    if (!details::write(out_buffer, ": ")) {
        return false;
    }
    if (!details::write(out_buffer, value)) {
        return false;
    }
    if (!details::write(out_buffer, "\r\n")) {
        return false;
    }
    return true;
}

inline void inplace_serialize_request(const request_view& req, std::span<std::byte> out_buffer, std::size_t& writed, errc& ec)
{
    std::size_t orig_size = out_buffer.size();

    ec = errc::invalid;

    NIO_ON_SCOPE_EXIT
    {
        if (ec == errc::ok) {
            writed = orig_size - out_buffer.size();
        } else {
            writed = 0;
        }
    };

    if (!details::headers_valid(req.headers))
        return;

    if (!inplace_serialize_request_line(req, out_buffer)) {
        ec = errc::incomplete_start_line;
        return;
    }

    std::size_t body_size = body_sizeof(req.body);

    if (body_size > 0) {
        if (!inplace_serialize_header(hdr_content_length, std::to_string(body_size), out_buffer)) {
            ec = errc::incomplete_headers;
            return;
        }
    }

    for (auto& [hdr_k, hdr_v] : req.headers) {
        if (!inplace_serialize_header(hdr_k, hdr_v, out_buffer)) {
            ec = errc::incomplete_headers;
            return;
        }
    }

    if (!details::write(out_buffer, "\r\n")) {
        ec = errc::incomplete_headers;
        return;
    }

    if (body_size > out_buffer.size()) {
        ec = errc::incomplete_body;
        return;
    }

    for (auto& part : req.body) {
        bool writed = details::write(out_buffer, part);
        NIO_INVARIANT(writed);
    }

    ec = errc::ok;
}

inline void inplace_serialize_response(const response_view& resp, std::span<std::byte> out_buffer, std::size_t& writed, errc& ec)
{
    std::size_t orig_size = out_buffer.size();

    ec = errc::invalid;

    NIO_ON_SCOPE_EXIT
    {
        if (ec == errc::ok) {
            writed = orig_size - out_buffer.size();
        } else {
            writed = 0;
        }
    };

    if (!details::headers_valid(resp.headers))
        return;

    if (!inplace_serialize_status_line(resp, out_buffer)) {
        ec = errc::incomplete_start_line;
        return;
    }

    std::size_t body_size = body_sizeof(resp.body);

    if (body_size > 0) {
        if (!inplace_serialize_header(hdr_content_length, std::to_string(body_size), out_buffer)) {
            ec = errc::incomplete_headers;
            return;
        }
    }

    for (auto& [hdr_k, hdr_v] : resp.headers) {
        if (!inplace_serialize_header(hdr_k, hdr_v, out_buffer)) {
            ec = errc::incomplete_headers;
            return;
        }
    }

    if (!details::write(out_buffer, "\r\n")) {
        ec = errc::incomplete_headers;
        return;
    }

    if (body_size > out_buffer.size()) {
        ec = errc::incomplete_body;
        return;
    }

    for (auto& part : resp.body) {
        bool writed = details::write(out_buffer, part);
        NIO_INVARIANT(writed);
    }

    ec = errc::ok;
}

}
