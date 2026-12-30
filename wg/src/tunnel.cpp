#include "nio/wg/tunnel.hpp"

#include <algorithm>
#include <array>

#include <nio/core/invariant.hpp>
#include <nio/core/memory/bytes.hpp>
#include <nio/core/unreachable.hpp>

#include "nio/wg/messages.hpp"

namespace nio::wg
{

namespace
{
    // The length of the IP packet at the start of `data`, nullopt if there is none: the rest is padding
    std::optional<std::size_t> ip_packet_size(std::span<const std::byte> data) noexcept
    {
        constexpr std::size_t ipv4_header = 20;
        constexpr std::size_t ipv6_header = 40;
        if (data.empty())
            return std::nullopt;

        switch (std::to_integer<unsigned>(data[0]) >> 4) {
            case 4: {
                if (data.size() < ipv4_header)
                    return std::nullopt;
                const std::size_t size = core::load_be<uint16_t>(data.subspan<2, 2>());
                if (size < ipv4_header || size > data.size())
                    return std::nullopt;
                return size;
            }
            case 6: {
                if (data.size() < ipv6_header)
                    return std::nullopt;
                const std::size_t size = ipv6_header + core::load_be<uint16_t>(data.subspan<4, 2>());
                if (size > data.size())
                    return std::nullopt;
                return size;
            }
            default:
                return std::nullopt;
        }
    }

    bool fire_if_due(io::deadline_t& timer, time_point now) noexcept
    {
        if (timer.is_never() || *timer > now)
            return false;
        timer.reset();
        return true;
    }

    bool positive(io::timeout_t timeout) noexcept
    {
        return !timeout.is_infinity() && *timeout > std::chrono::nanoseconds::zero();
    }
} // namespace

std::optional<tunnel> tunnel::create(const private_key_t& own, const public_key_t& peer, const settings_t& settings, const preshared_key_t& psk)
{
    auto handshake = initiator::create(own, peer, psk);
    if (!handshake)
        return std::nullopt;
    return tunnel(std::move(*handshake), settings);
}

tunnel::tunnel(initiator handshake, const settings_t& settings)
    : settings_(settings)
    , handshake_(std::move(handshake))
{
    NIO_INVARIANT(settings_.persistent_keepalive.is_infinity() || positive(settings_.persistent_keepalive));
    NIO_INVARIANT(positive(settings_.rekey_after_time));
    NIO_INVARIANT(positive(settings_.reject_after_time));
    NIO_INVARIANT(positive(settings_.rekey_timeout));
    NIO_INVARIANT(settings_.rekey_timeout_jitter >= std::chrono::nanoseconds::zero());
    NIO_INVARIANT(positive(settings_.keepalive_timeout));
    NIO_INVARIANT(positive(settings_.rekey_attempt_time));
}

bool tunnel::usable(const std::optional<session_t>& session, time_point now) const noexcept
{
    return session && now - session->created() < *settings_.reject_after_time && session->send_counter() < reject_after_messages;
}

std::chrono::nanoseconds tunnel::jitter() const
{
    std::array<std::byte, 4> bytes;
    details::random_bytes(bytes);
    const auto max = static_cast<uint64_t>(settings_.rekey_timeout_jitter.count());
    return std::chrono::nanoseconds(core::load_le<uint32_t>(bytes) % (max + 1));
}

void tunnel::send(std::span<const std::byte> ip_packet, io::datagram_batch_ref out, time_point now)
{
    if (queue_.size() >= settings_.queue_limit)
        queue_.pop_front();
    queue_.emplace_back(ip_packet.begin(), ip_packet.end());
    flush_queue(out, now);
}

void tunnel::start(io::datagram_batch_ref out, time_point now)
{
    send_keepalive(out, now);
}

void tunnel::send_keepalive(io::datagram_batch_ref out, time_point now)
{
    /*
    Queued packets do what a keepalive does

    WireGuard 6.5: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.6.5
    a keepalive is a transport message with a zero-length packet inside
    */
    if (queue_.empty())
        queue_.emplace_back();
    flush_queue(out, now);
}

void tunnel::flush_queue(io::datagram_batch_ref out, time_point now)
{
    if (queue_.empty())
        return;
    if (!usable(current_, now)) {
        send_initiation(out, now, false);
        return;
    }

    for (const auto& packet : queue_) {
        const std::size_t size = transport_size(packet.size(), settings_.mtu);
        // usable() checked the counter, the session can not run out in between
        const bool sent = current_->encrypt(packet, out.append(size));
        NIO_INVARIANT(sent);
        tx_bytes_ += size;
        any_packet_sent(now);
        if (!packet.empty())
            data_sent(now);
    }
    queue_.clear();

    // the initiator renews the session before it gets old
    if (current_->send_counter() > rekey_after_messages || now - current_->created() >= *settings_.rekey_after_time)
        send_initiation(out, now, false);
}

void tunnel::send_initiation(io::datagram_batch_ref out, time_point now, bool retry)
{
    // one initiation per rekey_timeout at most
    if (last_initiation_sent_ && now - *last_initiation_sent_ < *settings_.rekey_timeout)
        return;
    if (!retry)
        give_up_handshake_at_ = settings_.rekey_attempt_time.to_deadline(now);

    std::array<std::byte, initiation_size> initiation;
    if (!handshake_.make_initiation(initiation, std::chrono::system_clock::now(), now))
        return;
    std::ranges::copy(initiation, out.append(initiation.size()).begin());
    tx_bytes_ += initiation.size();

    last_initiation_sent_ = now;
    retransmit_at_ = io::deadline_t(now + *settings_.rekey_timeout + jitter());
    any_packet_sent(now);
}

void tunnel::handshake_complete(const session_keys_t& keys, io::datagram_batch_ref out, time_point now)
{
    retransmit_at_.reset();
    give_up_handshake_at_.reset();
    last_handshake_ = now;
    sent_lastminute_handshake_ = false;

    // the current session becomes the previous one; with no new one for 3 * reject_after_time both are forgotten
    previous_ = std::move(current_);
    current_.emplace(keys, now);
    zero_keys_at_ = io::deadline_t(now + 3 * *settings_.reject_after_time);

    // WireGuard 6.3: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.6.3
    // the queued packets go now; with none, a keepalive confirms the session: the responder may not send before it
    send_keepalive(out, now);
}

receive_result tunnel::receive(std::span<std::byte> datagram, io::datagram_batch_ref out, time_point now)
{
    const auto type = message_type(datagram);
    if (!type)
        return rejected_t { reject_reason_e::malformed };

    switch (*type) {
        case message_type_e::response: {
            const auto keys = handshake_.consume_response(datagram);
            if (!keys)
                return rejected_t { reject_reason_e::stale_handshake };
            rx_bytes_ += datagram.size();
            any_packet_received(now);
            handshake_complete(*keys, out, now);
            return nothing_t {};
        }
        case message_type_e::cookie_reply:
            if (!handshake_.consume_cookie_reply(datagram, now))
                return rejected_t { reject_reason_e::stale_handshake };
            return nothing_t {};
        case message_type_e::initiation:
            return rejected_t { reject_reason_e::unexpected };
        case message_type_e::transport:
            return receive_transport(datagram, out, now);
    }
    core::unreachable();
}

receive_result tunnel::receive_transport(std::span<std::byte> datagram, io::datagram_batch_ref out, time_point now)
{
    const auto header = parse_transport_header(datagram);
    session_t* session = nullptr;
    if (current_ && current_->local_index() == header->receiver_index)
        session = &*current_;
    else if (previous_ && previous_->local_index() == header->receiver_index)
        session = &*previous_;
    // WireGuard 6.2: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.6.2
    // a session Reject-After-Time old neither sends nor receives
    if (!session || now - session->created() >= *settings_.reject_after_time)
        return rejected_t { reject_reason_e::unknown_session };

    const auto packet = session->decrypt(datagram);
    if (!packet)
        return rejected_t { reject_reason_e::not_authentic };
    rx_bytes_ += datagram.size();
    any_packet_received(now);

    // the session is close to its end and the peer still talks over it: renew it once before it is refused
    const auto lastminute = *settings_.reject_after_time - *settings_.keepalive_timeout - *settings_.rekey_timeout;
    if (current_ && session == &*current_ && !sent_lastminute_handshake_ && now - session->created() >= lastminute) {
        sent_lastminute_handshake_ = true;
        send_initiation(out, now, false);
    }

    if (packet->empty())
        return nothing_t {}; // a keepalive
    const auto size = ip_packet_size(*packet);
    if (!size)
        return rejected_t { reject_reason_e::invalid_packet };
    data_received(now);
    return received_packet_t { packet->first(*size) };
}

void tunnel::tick(io::datagram_batch_ref out, time_point now)
{
    if (fire_if_due(retransmit_at_, now)) {
        if (!give_up_handshake_at_.is_never() && *give_up_handshake_at_ <= now) {
            // the peer does not answer: give up this handshake and what waited for it
            queue_.clear();
            if (zero_keys_at_.is_never())
                zero_keys_at_ = io::deadline_t(now + 3 * *settings_.reject_after_time);
        } else {
            send_initiation(out, now, true);
        }
    }

    if (fire_if_due(send_keepalive_at_, now)) {
        send_keepalive(out, now);
        if (need_another_keepalive_) {
            need_another_keepalive_ = false;
            send_keepalive_at_ = settings_.keepalive_timeout.to_deadline(now);
        }
    }

    // data went out and nothing came back: the peer may have lost the session
    if (fire_if_due(new_handshake_at_, now))
        send_initiation(out, now, false);

    if (fire_if_due(zero_keys_at_, now)) {
        current_.reset();
        previous_.reset();
    }

    if (fire_if_due(persistent_keepalive_at_, now))
        send_keepalive(out, now);
}

time_point tunnel::next_deadline() const noexcept
{
    time_point next = time_point::max();
    for (const auto& timer : { retransmit_at_, send_keepalive_at_, new_handshake_at_, zero_keys_at_, persistent_keepalive_at_ })
        if (!timer.is_never())
            next = std::min(next, *timer);
    return next;
}

tunnel_status_t tunnel::status(time_point now) const noexcept
{
    return tunnel_status_t {
        .up = usable(current_, now),
        .last_handshake = last_handshake_,
        .rx_bytes = rx_bytes_,
        .tx_bytes = tx_bytes_,
    };
}

void tunnel::any_packet_sent(time_point now)
{
    send_keepalive_at_.reset();
    persistent_keepalive_at_ = settings_.persistent_keepalive.to_deadline(now);
}

void tunnel::any_packet_received(time_point now)
{
    new_handshake_at_.reset();
    persistent_keepalive_at_ = settings_.persistent_keepalive.to_deadline(now);
}

// a handshake when nothing comes back for keepalive_timeout + rekey_timeout after data went out
void tunnel::data_sent(time_point now)
{
    if (new_handshake_at_.is_never())
        new_handshake_at_ = io::deadline_t(now + *settings_.keepalive_timeout + *settings_.rekey_timeout + jitter());
}

/*
WireGuard 6.5: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.6.5
a keepalive when there is nothing to send back for Keepalive-Timeout after data came: with no answer to its data the
peer takes the session for dead
*/
void tunnel::data_received(time_point now)
{
    if (send_keepalive_at_.is_never())
        send_keepalive_at_ = settings_.keepalive_timeout.to_deadline(now);
    else
        need_another_keepalive_ = true;
}

}
