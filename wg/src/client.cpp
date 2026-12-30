#include "nio/wg/client.hpp"

#include <algorithm>
#include <optional>
#include <utility>

#include <nio/core/invariant.hpp>
#include <nio/core/scope_exit.hpp>
#include <nio/io/cancel_scope.hpp>

namespace nio::wg
{

namespace
{
    time_point now() noexcept
    {
        return std::chrono::steady_clock::now();
    }
} // namespace

client_ptr client::connect(io::executor& e, const client_config_t& config, io::errc& ec)
{
    auto t = tunnel::create(config.own, config.peer, config.settings, config.psk);
    if (!t) {
        ec = io::errc::unknown;
        return nullptr;
    }
    auto socket = io::udp_socket::connect(e, config.address, config.port, ec);
    if (ec != io::errc::ok)
        return nullptr;

    client_ptr c(core::add_ref, new client(e, std::move(*t), std::move(socket), config.settings));
    // the first handshake goes at once, so the peer learns about us and the caller learns whether the tunnel comes up
    c->tunnel_.start(c->control_, now());
    c->start_timer_loop();
    c->after_tunnel();
    return c;
}

client::client(io::executor& e, tunnel t, io::udp_socket socket, const settings_t& settings)
    : tunnel_(std::move(t))
    , socket_(std::move(socket))
    , settings_(settings)
    , timer_wake_(e)
    , executor_(e)
{
}

void client::close()
{
    closed_ = true;
    timer_wake_.notify_later();
    wake_state_waiters();
    socket_.close();
}

io::task<void> client::async_send(io::datagram_batch_ref ip_packets, io::errc& ec)
{
    auto self = intrusive_from_this();
    NIO_INVARIANT(!sending_); // one sender at a time: the batch to encrypt into is the client's
    sending_ = true;
    NIO_ON_SCOPE_EXIT
    {
        sending_ = false;
        outgoing_.clear();
    };

    if (closed_) {
        ec = io::errc::cancelled;
        co_return;
    }

    const time_point t = now();
    for (std::size_t i = 0; i < ip_packets.count(); ++i)
        tunnel_.send(ip_packets[i], outgoing_, t);
    after_tunnel();

    ec = io::errc::ok;
    if (outgoing_.empty())
        co_return; // all queued until the handshake
    std::size_t sent = 0;
    co_await socket_.async_send(outgoing_, sent, ec);
    note_send_error(ec);
}

io::task<void> client::async_recv(io::datagram_batch_ref batch, io::errc& ec)
{
    auto self = intrusive_from_this();
    NIO_INVARIANT(!receiving_); // the socket has one reader
    receiving_ = true;
    NIO_ON_SCOPE_EXIT
    {
        receiving_ = false;
    };

    for (;;) {
        if (closed_) {
            ec = io::errc::cancelled;
            co_return;
        }
        co_await socket_.async_recv(batch, ec);
        // an ICMP "port unreachable" for an earlier datagram: the peer may be restarting, the tunnel goes on
        if (ec != io::errc::connection_refused)
            break;
    }
    if (ec != io::errc::ok)
        co_return;

    const time_point t = now();
    for (std::size_t i = 0; i < batch.count(); ++i) {
        const std::span<std::byte> datagram = batch[i];
        const receive_result result = tunnel_.receive(datagram, control_, t);
        if (const auto* packet = std::get_if<received_packet_t>(&result))
            batch.narrow(i, static_cast<std::size_t>(packet->packet.data() - datagram.data()), packet->packet.size());
        else
            batch.narrow(i, 0, 0); // nothing for the caller
    }
    after_tunnel();
}

client_status_t client::status() const
{
    const time_point t = now();
    client_status_t s;
    s.tunnel = tunnel_.status(t);
    const bool handshake_too_old = s.tunnel.last_handshake && t - *s.tunnel.last_handshake >= *settings_.reject_after_time;
    if (network_error_ || handshake_too_old)
        s.state = client_state_e::network_error;
    else if (s.tunnel.up)
        s.state = client_state_e::up;
    else
        s.state = client_state_e::down;
    return s;
}

io::task<client_state_e> client::async_wait_state_change(client_state_e known, io::errc& ec)
{
    auto self = intrusive_from_this();
    for (;;) {
        if (closed_) {
            ec = io::errc::cancelled;
            co_return known;
        }
        const client_state_e state = status().state;
        if (state != known) {
            ec = io::errc::ok;
            co_return state;
        }
        ec = co_await state_waiters_.wait(executor_);
        if (ec != io::errc::ok)
            co_return known;
    }
}

void client::after_tunnel()
{
    if (closed_)
        return;
    note_state();
    if (!control_.empty() && !control_running_)
        start_sending_control();
    // a later deadline needs no wakeup: tick() at the earlier one finds nothing due and the loop takes the new one
    if (io::deadline_t(next_deadline()) < timer_deadline_)
        timer_wake_.notify_later();
}

time_point client::next_deadline() const
{
    time_point next = tunnel_.next_deadline();
    const time_point t = now();
    if (const std::optional<time_point> last = tunnel_.status(t).last_handshake) {
        // the state changes then by itself, the tunnel has no deadline for it
        const time_point too_old = *last + *settings_.reject_after_time;
        if (too_old > t)
            next = std::min(next, too_old);
    }
    return next;
}

io::bg_task client::start_timer_loop()
{
    auto self = intrusive_from_this();
    while (!closed_) {
        timer_deadline_ = io::deadline_t(next_deadline());
        const io::errc ec = co_await io::with_deadline(timer_deadline_, timer_wake_.wait());
        if (closed_)
            co_return;
        if (ec == io::errc::ok)
            continue; // the deadline came closer
        if (ec != io::errc::timeout)
            co_return; // the executor stops
        tunnel_.tick(control_, now());
        after_tunnel();
    }
}

io::bg_task client::start_sending_control()
{
    auto self = intrusive_from_this();
    control_running_ = true;
    NIO_ON_SCOPE_EXIT
    {
        control_running_ = false;
    };

    // the datagrams that come while one batch is being sent wait for the next one
    while (!control_.empty() && !closed_) {
        std::swap(control_, control_in_flight_);
        std::size_t sent = 0;
        io::errc ec = io::errc::ok;
        co_await socket_.async_send(control_in_flight_, sent, ec);
        control_in_flight_.clear();
        note_send_error(ec);
    }
}

void client::note_send_error(io::errc ec) noexcept
{
    // only the lack of a route counts, the other errors of a datagram are ignored
    if (ec == io::errc::network_unreachable && !network_error_) {
        network_error_ = true;
        note_state();
    }
}

void client::note_state()
{
    const client_state_e state = status().state;
    if (state == noted_state_)
        return;
    noted_state_ = state;
    wake_state_waiters();
}

void client::wake_state_waiters()
{
    // through the executor: the caller is in the middle of a send or a receive
    io::resume_chain_later(executor_, state_waiters_.take_all(), io::errc::ok);
}

}
