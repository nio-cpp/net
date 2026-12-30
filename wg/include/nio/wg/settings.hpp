#pragma once

#include <chrono>
#include <cstddef>

#include <nio/io/timeout.hpp>

namespace nio::wg
{

using time_point = std::chrono::steady_clock::time_point;

/*
The peer drops data over a session older than its Reject-After-Time, so reject_after_time must not exceed it, and takes
the session for dead with no answer to its data within its Keepalive-Timeout + Rekey-Timeout, so keepalive_timeout
must stay below that.

WireGuard 6.1: https://www.wireguard.com/papers/wireguard.pdf#nameddest=subsection.6.1
the peer's Reject-After-Time is 180 s, Keepalive-Timeout 10 s, Rekey-Timeout 5 s

Precondition: every timeout is positive, only persistent_keepalive may be infinite
*/
struct settings_t
{
    // a keepalive after this much silence either way, infinite for none
    io::timeout_t persistent_keepalive { std::chrono::seconds(30) };
    // the packets are padded up to it, not past it
    std::size_t mtu = 1420;
    // packets kept while there is no session to send them with; the oldest is dropped when it is full
    std::size_t queue_limit = 256;

    io::timeout_t rekey_after_time { std::chrono::seconds(120) };
    io::timeout_t reject_after_time { std::chrono::seconds(180) };
    io::timeout_t rekey_timeout { std::chrono::seconds(5) };
    // not negative; an initiation sent by a timer goes up to this much later, so that two peers do not initiate at once
    std::chrono::nanoseconds rekey_timeout_jitter = std::chrono::milliseconds(333);
    io::timeout_t keepalive_timeout { std::chrono::seconds(10) };
    // an unanswered handshake is sent again every rekey_timeout until this much time after it started
    io::timeout_t rekey_attempt_time { std::chrono::seconds(90) };
};

}
