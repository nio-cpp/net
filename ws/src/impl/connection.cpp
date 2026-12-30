#include <algorithm>
#include <chrono>
#include <utility>

#include <nio/core/log.hpp>
#include <nio/core/meta/matcher.hpp>
#include <nio/ws/impl/connection.hpp>

namespace nio::ws
{

struct connection_core::write_done
{
    using io_cancellable = void;

    write_request& req;
    io::executor& e;
    io::scope_timer<io::executor> scope_timer {};

    bool await_ready() const noexcept { return req.done; }

    template <typename P>
    void await_suspend(std::coroutine_handle<P> h)
    {
        req.waiter = h;
        scope_timer.arm(e, io::details::scope_of(h), [this](io::cancel_reason_e reason) {
            if (req.done) {
                return; // woken already
            }
            // out of the queue, or out of in_flight_: the writer has copied the frame, it still goes out whole
            req.hook.unlink();
            req.ec = io::to_errc(reason);
            std::exchange(req.waiter, {}).resume();
        });
    }

    io::errc await_resume()
    {
        scope_timer.disarm();
        return req.ec;
    }
};

connection_core::connection_core(io::io_transport transport, std::vector<std::byte> recv_buf, uint32_t control_mask, connection_settings_t settings)
    : transport_(std::move(transport))
    , recv_(std::move(recv_buf))
    , control_mask_(control_mask)
    , settings_(settings)
{
}

void connection_core::start()
{
    keepalive_deadline_ = settings_.idle.to_deadline();
    loops_.start(read_loop(intrusive_from_this()));
    loops_.start(write_loop(intrusive_from_this()));
    loops_.start(ping_loop(intrusive_from_this()));
}

io::bg_task connection_core::start_close_detached()
{
    auto self = intrusive_from_this();

    // called from the destructor of the last handle: the writer must not run inside it
    co_await transport_.executor().jump_to_return_void();
    co_await close();
}

io::task<void> connection_core::read_loop(self_ptr /*self*/)
{
    std::vector<std::byte> buf;

    while (!stopped()) {
        if (transport_.should_yield())
            co_await transport_.yield();
        if (stopped())
            co_return; // failed while yielding: the transport is closed

        auto result = co_await read_frame(transport_, recv_, buf, settings_.max_frame_bytes);
        if (stopped())
            co_return;
        if (!result) {
            NIO_LOG_DEBUG("[ws] read_frame failed: {}", result.error());
            fail(result.error());
            co_return;
        }
        on_frame_received();

        frame_view fv = *result;
        switch (fv.opcode) {
            case opcode_e::ping:
                send_control(opcode_e::pong, fv.data);
                break;
            case opcode_e::pong:
                break;
            case opcode_e::close:
                if (state_ == state_e::close_sent) {
                    fail(io::errc::connection_closed);
                    co_return;
                }
                /*
                RFC 6455 5.5.1: https://www.rfc-editor.org/rfc/rfc6455#section-5.5.1
                answer with a close frame unless close() has queued ours. The writer fails the connection, and so wakes
                the readers, only once the reply is out, or they could stop the executor before it is sent. The reply
                has no body: nobody relies on the code coming back.
                */
                if (state_ == state_e::open)
                    send_control(opcode_e::close, {});
                state_ = state_e::replying;
                co_return;
            case opcode_e::text:
            case opcode_e::binary: {
                if (state_ == state_e::close_sent)
                    break; // we are closing: the data is of no use to anyone
                data_frame df { fv.opcode, std::exchange(buf, {}) };
                pending_bytes_ += df.memory_size();
                pending_frames_.push_back(std::move(df));
                readers_.resume_all(io::errc::ok);

                // backpressure: stop reading until the consumer catches up
                while (pending_bytes_ >= settings_.max_pending_bytes && !stopped() && state_ != state_e::close_sent) {
                    reader_paused_ = true;
                    (void) co_await read_resume_.wait();
                }
                if (reader_paused_) {
                    reader_paused_ = false;
                    on_frame_received(); // the silence was the consumer's fault, not the peer's
                }
                break;
            }
            case opcode_e::continuation:
                fail(io::errc::connection_broken);
                co_return;
        }
    }
}

io::task<void> connection_core::write_loop(self_ptr /*self*/)
{

    for (;;) {
        if (stopped())
            co_return;

        if (transport_.should_yield())
            co_await transport_.yield();
        if (stopped())
            co_return;

        if (!control_queue_.empty()) {
            control_frame frame = std::move(control_queue_.front());
            control_queue_.pop_front();
            if (frame.opcode == opcode_e::pong)
                --queued_pongs_;

            const io::deadline_t deadline = settings_.write.to_deadline();
            const io::errc ec = impl::own_timeout_errc(co_await write_frame(transport_, frame.opcode, frame.payload, control_mask_).with_deadline(deadline), deadline);
            if (ec != io::errc::ok) {
                fail(ec);
                co_return;
            }
            if (frame.opcode == opcode_e::close)
                on_close_sent(); // the reply to the peer's close: the connection stops
        } else if (!write_queue_.empty()) {
            write_request& req = write_queue_.front();
            write_queue_.pop_front();
            in_flight_.push_back(req);

            const write_result result = co_await core::visit_task(
                req.content,
                [&](const single_frame& frame) { return write_single(frame, req.mask); },
                [&](frame_filler_cref fill) { return write_batch(fill, req.mask); });
            // the waiter may have been destroyed during the write: then the request is gone from in_flight_
            if (!in_flight_.empty()) {
                in_flight_.pop_front();
                complete(req, result.ec); // the request lives in its waiter's frame, which may be gone after this
            }
            if (result.ec != io::errc::ok) {
                fail(result.ec);
                co_return;
            }
            if (result.close_sent)
                on_close_sent();
        } else {
            (void) co_await writer_wake_.wait();
        }
    }
}

io::task<connection_core::write_result> connection_core::write_single(single_frame frame, uint32_t mask)
{
    const io::deadline_t deadline = settings_.write.to_deadline();
    const io::errc ec = impl::own_timeout_errc(co_await write_frame(transport_, frame.opcode, frame.data, mask).with_deadline(deadline), deadline);
    co_return write_result { .ec = ec, .close_sent = frame.opcode == opcode_e::close };
}

io::task<connection_core::write_result> connection_core::write_batch(frame_filler_cref fill, uint32_t mask)
{
    constexpr std::size_t keep_capacity = 64 * 1024;

    frame_writer out(batch_, mask);
    fill(out);

    write_result result;
    const io::deadline_t deadline = settings_.write.to_deadline();
    if (!batch_.empty())
        (void) co_await transport_.async_write(std::span<const std::byte>(batch_), result.ec).with_deadline(deadline);
    result.ec = impl::own_timeout_errc(result.ec, deadline);

    batch_.clear();
    if (batch_.capacity() > keep_capacity)
        std::vector<std::byte>().swap(batch_);
    co_return result;
}

io::task<void> connection_core::ping_loop(self_ptr /*self*/)
{

    while (!stopped()) {
        if (!keepalive_deadline_.is_expired()) {
            // a frame moves the deadline later without waking the loop: it looks again once the old one passes
            (void) co_await io::with_deadline(keepalive_deadline_, pinger_wake_.wait());
            continue;
        }

        if (reader_paused_ && state_ != state_e::close_sent) {
            on_frame_received();
            continue;
        }
        if (ping_outstanding_) {
            fail(io::errc::connection_broken);
            co_return;
        }

        send_control(opcode_e::ping, {});
        ping_outstanding_ = true;
        keepalive_deadline_ = settings_.pong.to_deadline();
    }
}

void connection_core::on_frame_received()
{
    if (state_ == state_e::close_sent)
        return; // the deadline now bounds the wait for the peer's close, a data frame must not extend it
    ping_outstanding_ = false;
    // the pinger waits with the deadline it had: with none (infinite `settings.pong`) it is woken only here
    const bool pinger_untimed = keepalive_deadline_.is_never();
    keepalive_deadline_ = settings_.idle.to_deadline();
    if (pinger_untimed && !keepalive_deadline_.is_never())
        pinger_wake_.notify();
}

void connection_core::on_close_sent()
{
    // the writer resumes after fail() when the frame was handed to the transport before it closed:
    // `stopped` must stay, or the writer waits for a wake that never comes and close() hangs
    if (stopped())
        return;
    if (state_ == state_e::replying) {
        fail(io::errc::connection_closed); // the handshake is over
        return;
    }
    state_ = state_e::close_sent;
    ping_outstanding_ = true;
    keepalive_deadline_ = settings_.pong.to_deadline();
    read_resume_.notify();
    pinger_wake_.notify();
}

void connection_core::send_control(opcode_e opcode, std::span<const std::byte> payload)
{
    if (stopped())
        return;
    if (opcode == opcode_e::pong) {
        if (queued_pongs_ == settings_.max_queued_pongs) {
            NIO_LOG_WARN("[ws] {} pongs wait for the writer, the peer floods pings without reading: dropping it", queued_pongs_);
            fail(io::errc::connection_broken);
            return;
        }
        ++queued_pongs_;
    }
    control_queue_.push_back(control_frame { opcode, std::vector<std::byte>(payload.begin(), payload.end()) });
    writer_wake_.notify();
}

void connection_core::complete(write_request& req, io::errc ec)
{
    req.ec = ec;
    req.done = true;
    if (auto h = std::exchange(req.waiter, {}))
        h.resume();
}

void connection_core::fail(io::errc ec)
{
    if (stopped())
        return;
    NIO_LOG_DEBUG("[ws] connection failed: {}", ec);
    fail_ec_ = ec;
    state_ = state_e::stopped;
    transport_.close();

    readers_.resume_all(io::errc::ok);
    stopped_waiters_.resume_all(io::errc::ok);
    control_queue_.clear();
    queued_pongs_ = 0;
    while (!write_queue_.empty()) {
        write_request& req = write_queue_.front();
        write_queue_.pop_front();
        complete(req, ec);
    }

    loops_.cancel();
}

io::task<std::expected<frame_view, io::errc>> connection_core::read(std::vector<std::byte>& out)
{
    while (pending_frames_.empty()) {
        // `replying`: the reply to the peer's close is not out yet, the reader waits for it like for a frame, so that
        // a caller which stops on a failed read does not stop the executor before it is sent
        if (stopped())
            co_return std::unexpected(fail_ec_);
        if (state_ != state_e::open && state_ != state_e::replying)
            co_return std::unexpected(io::errc::connection_closed);

        // ok: a frame has come or the state has changed
        if (io::errc ec = co_await readers_.wait(transport_.executor()); ec != io::errc::ok)
            co_return std::unexpected(ec);
    }

    data_frame df = std::move(pending_frames_.front());
    pending_frames_.pop_front();
    pending_bytes_ -= df.memory_size();
    out = std::move(df.payload);

    if (reader_paused_ && pending_bytes_ < settings_.max_pending_bytes)
        read_resume_.notify();
    co_return frame_view { .opcode = df.opcode, .data = std::span(out) };
}

io::task<io::errc> connection_core::write(opcode_e opcode, std::span<const std::byte> data, uint32_t mask)
{
    if (stopped())
        co_return fail_ec_;
    if (state_ != state_e::open)
        co_return io::errc::connection_closed;

    write_request req { opcode, data, mask };
    write_queue_.push_back(req);
    writer_wake_.notify();
    co_return co_await write_done { req, transport_.executor() };
}

io::task<io::errc> connection_core::write_with(frame_filler_cref fill, uint32_t mask)
{
    if (stopped())
        co_return fail_ec_;
    if (state_ != state_e::open)
        co_return io::errc::connection_closed;

    write_request req { fill, mask };
    write_queue_.push_back(req);
    writer_wake_.notify();
    co_return co_await write_done { req, transport_.executor() };
}

io::task<void> connection_core::close()
{
    // the callers close the connection concurrently: the first to return may drop the last handle
    auto self = intrusive_from_this();

    if (state_ == state_e::open) {
        state_ = state_e::closing;
        readers_.resume_all(io::errc::ok);

        // queued behind the writes that are already waiting, so they still reach the peer before the close frame
        write_request req { opcode_e::close, {}, control_mask_ };
        write_queue_.push_back(req);
        writer_wake_.notify();
        if (co_await write_done { req, transport_.executor() } != io::errc::ok)
            fail(io::errc::connection_closed);
    }
    if (!stopped()) {
        // the peer's close is waited for as long as the caller's scope lasts
        if (co_await stopped_waiters_.wait(transport_.executor()) != io::errc::ok)
            fail(io::errc::connection_closed);
    }
    co_await loops_.close();
}

}
