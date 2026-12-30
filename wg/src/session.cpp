#include "nio/wg/session.hpp"

#include <algorithm>

#include <nio/core/invariant.hpp>

#include "nio/wg/messages.hpp"

namespace nio::wg
{

bool replay_window_t::accept(uint64_t counter) noexcept
{
    constexpr std::size_t block_count = bits / 64;
    if (counter >= reject_after_messages)
        return false;

    const uint64_t block = counter / 64;
    if (counter > greatest_) {
        // the blocks between the old greatest and the new one are new: clear them, no more than the whole bitmap
        const uint64_t current = greatest_ / 64;
        const uint64_t to_clear = std::min<uint64_t>(block - current, block_count);
        for (uint64_t i = 1; i <= to_clear; ++i)
            blocks_[(current + i) % block_count] = 0;
        greatest_ = counter;
    } else if (greatest_ - counter >= window_size) {
        return false;
    }

    uint64_t& bitmap = blocks_[block % block_count];
    const uint64_t bit = uint64_t { 1 } << (counter % 64);
    if (bitmap & bit)
        return false;
    bitmap |= bit;
    return true;
}

std::size_t transport_size(std::size_t packet_size, std::size_t mtu) noexcept
{
    const std::size_t aligned = (packet_size + padding_multiple - 1) / padding_multiple * padding_multiple;
    const std::size_t padded = std::min(aligned, std::max(packet_size, mtu));
    return transport_header_size + padded + aead_tag_size;
}

session_t::session_t(const session_keys_t& keys, std::chrono::steady_clock::time_point created)
    : send_(keys.send)
    , receive_(keys.receive)
    , local_index_(keys.local_index)
    , remote_index_(keys.remote_index)
    , created_(created)
{
}

bool session_t::encrypt(std::span<const std::byte> packet, std::span<std::byte> out)
{
    NIO_INVARIANT(out.size() >= packet.size() + keepalive_size);
    if (send_counter_ >= reject_after_messages)
        return false;

    const std::size_t padding = out.size() - keepalive_size - packet.size();
    write(transport_header_t { .receiver_index = remote_index_, .counter = send_counter_ }, out.first<transport_header_size>());
    send_.seal(send_counter_, packet, {}, out.subspan(transport_header_size), padding);
    ++send_counter_;
    return true;
}

std::optional<std::span<std::byte>> session_t::decrypt(std::span<std::byte> datagram)
{
    const auto header = parse_transport_header(datagram);
    if (!header || header->receiver_index != local_index_ || header->counter >= reject_after_messages)
        return std::nullopt;

    const auto encrypted = datagram.subspan(transport_header_size);
    const auto packet = encrypted.first(encrypted.size() - aead_tag_size);
    if (!receive_.open(header->counter, encrypted, {}, packet))
        return std::nullopt;
    // only now: a forged counter must not move the window
    if (!window_.accept(header->counter))
        return std::nullopt;
    return packet;
}

}
