#include "nio/wg/messages.hpp"

#include <algorithm>

#include <nio/core/memory/bytes.hpp>
#include <nio/core/unreachable.hpp>

namespace nio::wg
{

namespace
{
    // Reads the fields one after another; the caller has checked the size, so it never runs out
    struct reader_t
    {
        std::span<const std::byte> in;

        uint32_t u32() noexcept { return core::load_le<uint32_t>(take<4>()); }
        uint64_t u64() noexcept { return core::load_le<uint64_t>(take<8>()); }

        template <std::size_t N>
        void bytes(std::array<std::byte, N>& out) noexcept
        {
            std::ranges::copy(take<N>(), out.begin());
        }

        template <std::size_t N>
        std::span<const std::byte, N> take() noexcept
        {
            auto out = in.first<N>();
            in = in.subspan(N);
            return out;
        }
    };

    struct writer_t
    {
        std::span<std::byte> out;

        void u32(uint32_t v) noexcept { core::store_le<uint32_t>(take<4>(), v); }
        void u64(uint64_t v) noexcept { core::store_le<uint64_t>(take<8>(), v); }

        template <std::size_t N>
        void bytes(const std::array<std::byte, N>& in) noexcept
        {
            std::ranges::copy(in, take<N>().begin());
        }

        template <std::size_t N>
        std::span<std::byte, N> take() noexcept
        {
            auto field = out.first<N>();
            out = out.subspan(N);
            return field;
        }
    };

    // The reader past the type word of a datagram of `type`, nullopt if it is something else
    std::optional<reader_t> open(std::span<const std::byte> datagram, message_type_e type) noexcept
    {
        if (message_type(datagram) != type)
            return std::nullopt;
        return reader_t { datagram.subspan(4) };
    }

    writer_t begin(std::span<std::byte> out, message_type_e type) noexcept
    {
        writer_t w { out };
        w.u32(static_cast<uint32_t>(type));
        return w;
    }

    // `type` if the datagram has a size a message of it can have
    std::optional<message_type_e> if_fits(message_type_e type, bool size_fits) noexcept
    {
        return size_fits ? std::optional(type) : std::nullopt;
    }
} // namespace

std::optional<message_type_e> message_type(std::span<const std::byte> datagram) noexcept
{
    if (datagram.size() < 4)
        return std::nullopt;

    // the whole word: the enum is one byte and would drop the reserved bytes
    const uint32_t word = core::load_le<uint32_t>(datagram.first<4>());
    if (word < static_cast<uint32_t>(message_type_e::initiation) || word > static_cast<uint32_t>(message_type_e::transport))
        return std::nullopt; // an unknown type, or the reserved bytes are not zero

    const auto type = static_cast<message_type_e>(word);
    switch (type) {
        case message_type_e::initiation:
            return if_fits(type, datagram.size() == initiation_size);
        case message_type_e::response:
            return if_fits(type, datagram.size() == response_size);
        case message_type_e::cookie_reply:
            return if_fits(type, datagram.size() == cookie_reply_size);
        case message_type_e::transport:
            return if_fits(type, datagram.size() >= keepalive_size);
    }
    core::unreachable();
}

std::optional<initiation_t> parse_initiation(std::span<const std::byte> datagram) noexcept
{
    auto r = open(datagram, message_type_e::initiation);
    if (!r)
        return std::nullopt;
    initiation_t m;
    m.sender_index = r->u32();
    r->bytes(m.ephemeral);
    r->bytes(m.encrypted_static);
    r->bytes(m.encrypted_timestamp);
    r->bytes(m.mac1);
    r->bytes(m.mac2);
    return m;
}

std::optional<response_t> parse_response(std::span<const std::byte> datagram) noexcept
{
    auto r = open(datagram, message_type_e::response);
    if (!r)
        return std::nullopt;
    response_t m;
    m.sender_index = r->u32();
    m.receiver_index = r->u32();
    r->bytes(m.ephemeral);
    r->bytes(m.encrypted_nothing);
    r->bytes(m.mac1);
    r->bytes(m.mac2);
    return m;
}

std::optional<cookie_reply_t> parse_cookie_reply(std::span<const std::byte> datagram) noexcept
{
    auto r = open(datagram, message_type_e::cookie_reply);
    if (!r)
        return std::nullopt;
    cookie_reply_t m;
    m.receiver_index = r->u32();
    r->bytes(m.nonce);
    r->bytes(m.encrypted_cookie);
    return m;
}

std::optional<transport_header_t> parse_transport_header(std::span<const std::byte> datagram) noexcept
{
    auto r = open(datagram, message_type_e::transport);
    if (!r)
        return std::nullopt;
    transport_header_t h;
    h.receiver_index = r->u32();
    h.counter = r->u64();
    return h;
}

void write(const initiation_t& message, std::span<std::byte, initiation_size> out) noexcept
{
    writer_t w = begin(out, message_type_e::initiation);
    w.u32(message.sender_index);
    w.bytes(message.ephemeral);
    w.bytes(message.encrypted_static);
    w.bytes(message.encrypted_timestamp);
    w.bytes(message.mac1);
    w.bytes(message.mac2);
}

void write(const response_t& message, std::span<std::byte, response_size> out) noexcept
{
    writer_t w = begin(out, message_type_e::response);
    w.u32(message.sender_index);
    w.u32(message.receiver_index);
    w.bytes(message.ephemeral);
    w.bytes(message.encrypted_nothing);
    w.bytes(message.mac1);
    w.bytes(message.mac2);
}

void write(const cookie_reply_t& message, std::span<std::byte, cookie_reply_size> out) noexcept
{
    writer_t w = begin(out, message_type_e::cookie_reply);
    w.u32(message.receiver_index);
    w.bytes(message.nonce);
    w.bytes(message.encrypted_cookie);
}

void write(const transport_header_t& header, std::span<std::byte, transport_header_size> out) noexcept
{
    writer_t w = begin(out, message_type_e::transport);
    w.u32(header.receiver_index);
    w.u64(header.counter);
}

}
