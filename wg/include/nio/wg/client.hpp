#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

#include <nio/core/ip/ipv4.hpp>
#include <nio/core/memory/intrusive_ptr.hpp>
#include <nio/core/memory/intrusive_ref_counter.hpp>
#include <nio/core/unreachable.hpp>
#include <nio/io/base/event.hpp>
#include <nio/io/base/wait_queue.hpp>
#include <nio/io/datagram_batch.hpp>
#include <nio/io/executor.hpp>
#include <nio/io/udp_socket.hpp>
#include <nio/wg/keys.hpp>
#include <nio/wg/settings.hpp>
#include <nio/wg/tunnel.hpp>

namespace nio::wg
{

struct client_config_t
{
    private_key_t own;
    public_key_t peer;
    preshared_key_t psk;
    core::ipv4 address;
    uint16_t port = 0;
    settings_t settings;
};

enum struct client_state_e
{
    down, // no handshake yet, or the session is gone and a new one is being made
    up,
    network_error, // no route for a datagram, which stays for good, or the handshake is older than reject_after_time
};

constexpr std::string_view to_string(client_state_e state)
{
    switch (state) {
        case client_state_e::down:
            return "down";
        case client_state_e::up:
            return "up";
        case client_state_e::network_error:
            return "network_error";
    }
    core::unreachable();
}

struct client_status_t
{
    client_state_e state = client_state_e::down;
    tunnel_status_t tunnel;
};

struct client;
using client_ptr = core::intrusive_ptr<client>;

// Keeps handshakes and keepalives going by itself; the last client_ptr closes it
struct client : core::intrusive_handle_counter<client>
{
    // nullptr on error; errc::unknown: the peer's key is unusable
    static client_ptr connect(io::executor& e, const client_config_t& config, io::errc& ec);

    client(client&&) = delete;
    client& operator=(client&&) = delete;

    // packets wait in the tunnel while there is no session; a batch stops at the datagram that fails
    // NOTE: one at a time
    io::task<void> async_send(io::datagram_batch_ref ip_packets, io::errc& ec);

    /*
    Each datagram is narrowed to its IP packet, or to nothing for the protocol's own. ICMP "port unreachable" is no
    error here.
    NOTE: one at a time
    */
    io::task<void> async_recv(io::datagram_batch_ref batch, io::errc& ec);

    client_status_t status() const;

    // any number of coroutines may wait
    io::task<client_state_e> async_wait_state_change(client_state_e known, io::errc& ec);

    void close();

    void on_last_handle() { close(); }

private:
    client(io::executor& e, tunnel t, io::udp_socket socket, const settings_t& settings);

    // after each call into the tunnel: send what it gave and wake the timer loop if the next deadline came closer
    void after_tunnel();
    // the deadlines of the tunnel and the moment the handshake gets too old
    time_point next_deadline() const;
    io::bg_task start_timer_loop();
    io::bg_task start_sending_control();
    void note_send_error(io::errc ec) noexcept;
    // wakes the waiters of the state if it has changed
    void note_state();
    void wake_state_waiters();

    tunnel tunnel_;
    io::udp_socket socket_;
    settings_t settings_;
    bool closed_ = false;
    bool network_error_ = false;
    bool sending_ = false;
    bool receiving_ = false;

    // the protocol's own datagrams
    io::datagram_vector control_;
    io::datagram_vector control_in_flight_;
    bool control_running_ = false;
    // the batch async_send() encrypts into
    io::datagram_vector outgoing_;

    io::event<io::executor> timer_wake_;
    io::deadline_t timer_deadline_; // what start_timer_loop() waits for

    io::executor& executor_;
    io::wait_queue<> state_waiters_;
    client_state_e noted_state_ = client_state_e::down; // what note_state() saw last
};

}
