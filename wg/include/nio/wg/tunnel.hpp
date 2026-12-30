#pragma once

#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <variant>
#include <vector>

#include <nio/io/datagram_batch.hpp>
#include <nio/wg/handshake.hpp>
#include <nio/wg/keys.hpp>
#include <nio/wg/session.hpp>
#include <nio/wg/settings.hpp>

namespace nio::wg
{

// Points into the datagram, decrypted in place, without the padding
struct received_packet_t
{
    std::span<std::byte> packet;
};

// The datagram was the protocol's own: nothing for the caller
struct nothing_t
{
};

enum struct reject_reason_e
{
    malformed, // not a WireGuard message
    unexpected, // an initiation: the initiator never gets one
    stale_handshake, // a response or a cookie reply that does not answer our last initiation
    unknown_session, // a transport message to a session we do not have or that is too old
    not_authentic, // the tag does not match, or the counter is a replay
    invalid_packet, // decrypted, but not an IPv4 or IPv6 packet
};

struct rejected_t
{
    reject_reason_e reason;
};

using receive_result = std::variant<received_packet_t, nothing_t, rejected_t>;

struct tunnel_status_t
{
    // there is a session to send with right now
    bool up = false;
    std::optional<time_point> last_handshake;
    uint64_t rx_bytes = 0;
    uint64_t tx_bytes = 0;
};

/*
The initiator side of a WireGuard peer without IO: datagrams to send are appended to `out`, one per slot, the caller
sends them and calls tick() by next_deadline(). The time is the `now` the caller gives; only the timestamp of the
handshake is read from the system clock.
*/
struct tunnel
{
    // nullopt: the peer's key is of a small order
    static std::optional<tunnel> create(const private_key_t& own, const public_key_t& peer, const settings_t& settings = {}, const preshared_key_t& psk = {});

    // queued while there is no session, and a handshake is started then
    void send(std::span<const std::byte> ip_packet, io::datagram_batch_ref out, time_point now);

    // a keepalive over the session, or a handshake if there is none
    void start(io::datagram_batch_ref out, time_point now);

    // `datagram` is decrypted in place
    receive_result receive(std::span<std::byte> datagram, io::datagram_batch_ref out, time_point now);

    void tick(io::datagram_batch_ref out, time_point now);
    // time_point::max() if no timer is armed
    time_point next_deadline() const noexcept;

    tunnel_status_t status(time_point now) const noexcept;

private:
    tunnel(initiator handshake, const settings_t& settings);

    bool usable(const std::optional<session_t>& session, time_point now) const noexcept;
    std::chrono::nanoseconds jitter() const;

    void send_initiation(io::datagram_batch_ref out, time_point now, bool retry);
    void send_keepalive(io::datagram_batch_ref out, time_point now);
    void flush_queue(io::datagram_batch_ref out, time_point now);
    void handshake_complete(const session_keys_t& keys, io::datagram_batch_ref out, time_point now);
    receive_result receive_transport(std::span<std::byte> datagram, io::datagram_batch_ref out, time_point now);

    // the events the timers follow
    void any_packet_sent(time_point now);
    void any_packet_received(time_point now);
    void data_sent(time_point now);
    void data_received(time_point now);

    settings_t settings_;
    initiator handshake_;
    std::optional<session_t> current_;
    std::optional<session_t> previous_;
    std::deque<std::vector<std::byte>> queue_;

    std::optional<time_point> last_initiation_sent_;
    std::optional<time_point> last_handshake_;
    bool sent_lastminute_handshake_ = false;
    bool need_another_keepalive_ = false;

    io::deadline_t retransmit_at_;
    // checked only when a retransmit is due, so next_deadline() leaves it out
    io::deadline_t give_up_handshake_at_;
    io::deadline_t send_keepalive_at_;
    io::deadline_t new_handshake_at_;
    io::deadline_t zero_keys_at_;
    io::deadline_t persistent_keepalive_at_;

    uint64_t rx_bytes_ = 0;
    uint64_t tx_bytes_ = 0;
};

}
