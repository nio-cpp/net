#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <optional>
#include <span>

#include "nio/core/invariant.hpp"
#include "nio/core/memory/bytes.hpp"
#include "nio/core/unreachable.hpp"

namespace nio::ws
{

// RFC 6455 1.3: https://www.rfc-editor.org/rfc/rfc6455#section-1.3
// the GUID appended to Sec-WebSocket-Key to compute Sec-WebSocket-Accept
inline constexpr std::string_view key_add = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

enum struct opcode_e : uint8_t
{
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA
};

inline std::string_view to_string(opcode_e ec)
{
    switch (ec) {
        case opcode_e::continuation:
            return "continuation";
        case opcode_e::text:
            return "text";
        case opcode_e::binary:
            return "binary";
        case opcode_e::close:
            return "close";
        case opcode_e::ping:
            return "ping";
        case opcode_e::pong:
            return "pong";
    }

    nio::core::unreachable();
}

constexpr bool is_valid_opcode(opcode_e e)
{
    switch (e) {
        case opcode_e::continuation:
        case opcode_e::text:
        case opcode_e::binary:
        case opcode_e::close:
        case opcode_e::ping:
        case opcode_e::pong:
            return true;
        default:
            return false;
    }
}

enum [[nodiscard]] errc
{
    ok,
    incomplete_header,
    incomplete_extended_size,
    incomplete_mask,
    incomplete_data,
    invalid,
    not_final_frame,
    bad_opcode,
    continuation_not_supported,
    control_frame_too_large,
    frame_too_large,
    buffer_too_small,
};

inline std::string_view to_string(errc ec)
{
    switch (ec) {
        case ok:
            return "ok";
        case incomplete_header:
            return "incomplete_header";
        case incomplete_extended_size:
            return "incomplete_extended_size";
        case incomplete_mask:
            return "incomplete_mask";
        case incomplete_data:
            return "incomplete_data";
        case invalid:
            return "invalid";
        case not_final_frame:
            return "not_final_frame";
        case bad_opcode:
            return "bad_opcode";
        case continuation_not_supported:
            return "continuation_not_supported";
        case control_frame_too_large:
            return "control_frame_too_large";
        case frame_too_large:
            return "frame_too_large";
        case buffer_too_small:
            return "buffer_too_small";
    }

    nio::core::unreachable();
}

// RFC 6455 5.2: https://www.rfc-editor.org/rfc/rfc6455#section-5.2
struct header
{
    bool fin;
    bool rsv1;
    bool rsv2;
    bool rsv3;
    opcode_e opcode;

    bool masked;
    uint64_t payload_len; // 126 and 127: the length follows in 2 and 8 bytes

    static constexpr std::optional<header> parse(std::byte b1, std::byte b2)
    {
        uint8_t u1 = (uint8_t) b1;
        uint8_t u2 = (uint8_t) b2;

        header h;
        h.fin = (u1 & 0b10000000) != 0;
        h.rsv1 = (u1 & 0b01000000) != 0;
        h.rsv2 = (u1 & 0b00100000) != 0;
        h.rsv3 = (u1 & 0b00010000) != 0;

        h.opcode = (opcode_e) (u1 & 0b00001111);
        if (!is_valid_opcode(h.opcode))
            return std::nullopt;
        h.masked = (u2 & 0b10000000) != 0;
        h.payload_len = (u2 & 0b01111111);

        return h;
    }

    constexpr void serialize(std::byte& b1, std::byte& b2)
    {
        NIO_INVARIANT(payload_len <= 127);

        uint8_t u1 = 0;
        uint8_t u2 = 0;

        u1 |= (fin ? 0b10000000 : 0);
        u1 |= (rsv1 ? 0b01000000 : 0);
        u1 |= (rsv2 ? 0b00100000 : 0);
        u1 |= (rsv3 ? 0b00010000 : 0);
        u1 |= static_cast<uint8_t>(opcode);

        u2 |= (masked ? 0b10000000 : 0);
        u2 |= static_cast<uint8_t>(payload_len);

        b1 = (std::byte) u1;
        b2 = (std::byte) u2;
    }
};

constexpr bool is_control(opcode_e opcode)
{
    return (static_cast<uint8_t>(opcode) & 0x8) != 0;
}

struct frame_view
{
    opcode_e opcode;
    std::span<std::byte> data;
};

constexpr void inplace_xor_data(std::span<std::byte> data, std::uint32_t mask)
{
    if (mask == 0)
        return;

    // the mask twice in a row: every 8-byte chunk starts at a multiple of 4, so its bytes line up with the mask
    std::array<std::byte, 8> mask_bytes;
    core::store_be<uint32_t>(std::span(mask_bytes).first<4>(), mask);
    std::copy_n(mask_bytes.begin(), 4, mask_bytes.begin() + 4);
    const auto mask64 = std::bit_cast<std::uint64_t>(mask_bytes);

    std::size_t i = 0;
    for (; i + 8 <= data.size(); i += 8) {
        std::array<std::byte, 8> chunk;
        std::copy_n(data.begin() + i, 8, chunk.begin());
        chunk = std::bit_cast<std::array<std::byte, 8>>(std::bit_cast<std::uint64_t>(chunk) ^ mask64);
        std::copy_n(chunk.begin(), 8, data.begin() + i);
    }
    for (; i < data.size(); ++i)
        data[i] ^= mask_bytes[i % 4];
}

/*
The payload is unmasked where it lies, `frame.data` points into `data`; `consumed` is the size of the header only.
`frame_too_large` comes as soon as the header is in, before the payload.

Deliberate departures from the RFC:

RFC 6455 5.1: https://www.rfc-editor.org/rfc/rfc6455#section-5.1
a server must close the connection on an unmasked frame, a client on a masked one. Both are accepted either way: the
masking only protects intermediaries from untrusted payloads, see `consts::default_mask`.

RFC 6455 5.2: https://www.rfc-editor.org/rfc/rfc6455#section-5.2
RSV1-3 must be 0 unless an extension defines them. They are ignored: no extension is negotiated, so a peer that sets
them breaks the protocol on its own.

RFC 6455 8.1: https://www.rfc-editor.org/rfc/rfc6455#section-8.1
an endpoint must fail the connection on invalid UTF-8. `text` payloads and close reasons are passed on unchecked: a
string is up to the one who makes it.

RFC 6455 5.4: https://www.rfc-editor.org/rfc/rfc6455#section-5.4
a message may be split into fragments. Every message is expected as one frame: a frame without FIN is
`not_final_frame`.
*/
constexpr void decode_frame_inplace(std::span<std::byte> data, std::size_t& consumed, frame_view& frame, errc& ec, std::uint64_t max_payload = UINT64_MAX)
{
    ec = invalid;
    const std::size_t orig_size = data.size();

    if (data.size() < 2) {
        ec = incomplete_header;
        return;
    }

    auto h_opt = header::parse(data[0], data[1]);
    if (!h_opt) {
        ec = bad_opcode;
        return;
    }
    header h = *h_opt;

    if (!h.fin) {
        ec = not_final_frame;
        return;
    }
    if (h.opcode == opcode_e::continuation) {
        ec = continuation_not_supported;
        return;
    }

    data = data.subspan(2);

    if (h.payload_len == 126) {
        if (data.size() < 2) {
            ec = incomplete_extended_size;
            return;
        }
        h.payload_len = core::load_be<uint16_t>(data.first<2>());
        data = data.subspan(2);
    } else if (h.payload_len == 127) {
        if (data.size() < 8) {
            ec = incomplete_extended_size;
            return;
        }
        h.payload_len = core::load_be<uint64_t>(data.first<8>());
        data = data.subspan(8);
    }

    std::uint32_t mask = 0;

    if (h.masked) {
        if (data.size() < 4) {
            ec = incomplete_mask;
            return;
        }
        mask = core::load_be<uint32_t>(data.first<4>());
        data = data.subspan(4);
    }

    // RFC 6455 5.5: https://www.rfc-editor.org/rfc/rfc6455#section-5.5
    // a control frame has at most 125 bytes of payload
    if (is_control(h.opcode) && h.payload_len > 125) {
        ec = control_frame_too_large;
        return;
    }
    if (h.payload_len > max_payload) {
        ec = frame_too_large;
        return;
    }

    if (data.size() < h.payload_len) {
        ec = incomplete_data;
        return;
    }

    frame = frame_view {
        .opcode = h.opcode,
        .data = data.subspan(0, h.payload_len),
    };
    inplace_xor_data(frame.data, mask);
    consumed = orig_size - data.size();
    ec = ok;
}

constexpr std::size_t payload_len_sizeof(std::size_t size)
{
    if (size <= 125) {
        return 0;
    } else if (size <= 0xFFFF) {
        return 2;
    } else
        return 8;
}

constexpr std::size_t mask_sizeof(std::uint32_t mask)
{
    return mask == 0 ? 0 : 4;
}

constexpr std::size_t frame_sizeof(frame_view frame, std::uint32_t mask)
{
    return 2 + payload_len_sizeof(frame.data.size()) + mask_sizeof(mask);
}

constexpr std::uint8_t to_payload_len(std::size_t size)
{
    if (size <= 125) {
        return size;
    } else if (size <= 0xFFFF) {
        return 126;
    } else
        return 127;
}

constexpr void encode_frame_inplace(std::span<std::byte> buffer, std::size_t& encoded_ret, frame_view frame, uint32_t mask, errc& ec)
{
    ec = ok;
    if (buffer.size() < frame_sizeof(frame, mask) + frame.data.size()) {
        encoded_ret = 0;
        ec = buffer_too_small;
        return;
    }

    std::size_t encoded = 0;

    header h {
        .fin = 1,
        .rsv1 = 0,
        .rsv2 = 0,
        .rsv3 = 0,
        .opcode = frame.opcode,
        .masked = mask != 0,
        .payload_len = to_payload_len(frame.data.size())
    };

    if (!is_valid_opcode(frame.opcode)) {
        ec = bad_opcode;
        return;
    }

    switch (frame.opcode) {
        case opcode_e::continuation:
            ec = continuation_not_supported;
            return;
        case opcode_e::text:
        case opcode_e::binary:
            break;
        case opcode_e::close:
        case opcode_e::ping:
        case opcode_e::pong:
            // RFC 6455 5.5: https://www.rfc-editor.org/rfc/rfc6455#section-5.5
            // all control frames must have a payload length of 125 bytes or less and must not be fragmented
            if (frame.data.size() > 125) {
                ec = control_frame_too_large;
                return;
            }
    }

    h.serialize(buffer[0], buffer[1]);

    encoded += 2;
    buffer = buffer.subspan(2);

    if (126 <= frame.data.size() && frame.data.size() <= 0xFFFF) {
        core::store_be<uint16_t>(buffer.first<2>(), frame.data.size());
        encoded += 2;
        buffer = buffer.subspan(2);
    } else if (frame.data.size() > 0xFFFF) {
        core::store_be<uint64_t>(buffer.first<8>(), frame.data.size());
        encoded += 8;
        buffer = buffer.subspan(8);
    }

    if (mask != 0) {
        core::store_be<uint32_t>(buffer.first<4>(), mask);
        encoded += 4;
        buffer = buffer.subspan(4);
    }

    if (frame.data.size() > 0) {
        std::copy(frame.data.begin(), frame.data.end(), buffer.begin());
        inplace_xor_data(buffer.subspan(0, frame.data.size()), mask);
        encoded += frame.data.size();
    }

    encoded_ret = encoded;
}

}

namespace std
{

template <>
struct formatter<nio::ws::errc> : formatter<std::string_view>
{
    static auto format(nio::ws::errc e, auto& ctx) -> decltype(ctx.out()) { return std::format_to(ctx.out(), "{}", to_string(e)); }
};

template <>
struct formatter<nio::ws::opcode_e> : formatter<std::string_view>
{
    static auto format(nio::ws::opcode_e e, auto& ctx) -> decltype(ctx.out()) { return std::format_to(ctx.out(), "{}", to_string(e)); }
};

}
