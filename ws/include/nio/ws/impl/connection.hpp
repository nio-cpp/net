#pragma once

#include <coroutine>
#include <cstdint>
#include <deque>
#include <expected>
#include <span>
#include <variant>
#include <vector>

#include <nio/core/memory/intrusive_ptr.hpp>
#include <nio/core/memory/intrusive_ref_counter.hpp>
#include <nio/io/base/event.hpp>
#include <nio/io/base/wait_queue.hpp>
#include <nio/io/errc.hpp>
#include <nio/io/task_group.hpp>
#include <nio/io/tasks.hpp>
#include <nio/io/timeout.hpp>
#include <nio/io/transport.hpp>
#include <nio/ws/settings.hpp>
#include <nio/ws/utils/batch.hpp>
#include <nio/ws/utils/frame.hpp>
#include <nio/ws/utils/io.hpp>

#include <boost/intrusive/list.hpp>

namespace nio::ws
{

// One reader, one writer and one pinger loop share the transport; control frames go before user writes
struct connection_core : core::intrusive_handle_counter<connection_core>
{
    struct data_frame
    {
        opcode_e opcode;
        std::vector<std::byte> payload;

        // sizeof counts too, or a flood of empty frames would not count against `max_pending_bytes`
        std::size_t memory_size() const noexcept { return sizeof(data_frame) + payload.size(); }
    };

    bool is_closed() const noexcept { return state_ != state_e::open; }
    // for the frames the connection sends by itself (ping, pong, close)
    uint32_t control_mask() const noexcept { return control_mask_; }

    io::task<std::expected<frame_view, io::errc>> read(std::vector<std::byte>& out);
    // when cancelled, a frame being written still goes out whole
    io::task<io::errc> write(opcode_e opcode, std::span<const std::byte> data, uint32_t mask);
    io::task<io::errc> write_with(frame_filler_cref fill, uint32_t mask);
    /*
    Sends the close frame after the writes queued before and waits until the connection is down: the peer has
    answered, `settings.pong` has passed or the connection has failed. A connection closing already is only waited for.
    When the caller's scope ends first, the connection is dropped at once, the close frame not yet sent is lost
    */
    io::task<void> close();

    void on_last_handle()
    {
        if (!is_closed())
            start_close_detached();
    }

    virtual ~connection_core() = default;

protected:
    connection_core(io::io_transport transport, std::vector<std::byte> recv_buf, uint32_t control_mask, connection_settings_t settings);

    connection_core(const connection_core&) = delete;
    connection_core& operator=(const connection_core&) = delete;

    // NOTE: call once, after the core is owned by an intrusive_ptr
    void start();

private:
    // Only goes down the list, maybe skipping steps; only `open` accepts writes, fail() goes to `stopped` from any state
    enum struct state_e
    {
        open, // reads and writes
        closing, // close() queued our close frame behind the pending writes; data still arrives
        replying, // the peer's close came first: the next close frame we write ends the handshake
        close_sent, // our close is out, waiting for the peer's one within `settings.pong`; data is dropped
        stopped, // the transport is closed, the loops exit
    };

    struct single_frame
    {
        opcode_e opcode;
        std::span<const std::byte> data;
    };

    struct write_result
    {
        io::errc ec = io::errc::ok;
        bool close_sent = false;
    };

    struct write_request
    {
        write_request(opcode_e opcode, std::span<const std::byte> data, uint32_t mask)
            : content(single_frame { opcode, data })
            , mask(mask)
        {
        }

        write_request(frame_filler_cref fill, uint32_t mask)
            : content(fill)
            , mask(mask)
        {
        }

        // lives in the frame of the waiting coroutine, leaves the queue when it is destroyed or cancelled
        boost::intrusive::list_member_hook<boost::intrusive::link_mode<boost::intrusive::auto_unlink>> hook;
        std::variant<single_frame, frame_filler_cref> content;
        uint32_t mask;
        io::errc ec = io::errc::ok;
        bool done = false;
        std::coroutine_handle<> waiter;
    };

    struct control_frame
    {
        opcode_e opcode;
        std::vector<std::byte> payload;
    };

    using write_queue = boost::intrusive::list<
        write_request,
        boost::intrusive::member_hook<write_request, decltype(write_request::hook), &write_request::hook>,
        boost::intrusive::constant_time_size<false>>;

    struct write_done;

    // the loops keep the core in `self`, see io::task_group
    io::task<void> read_loop(self_ptr self);
    io::task<void> write_loop(self_ptr self);
    io::task<write_result> write_single(single_frame frame, uint32_t mask);
    io::task<write_result> write_batch(frame_filler_cref fill, uint32_t mask);
    io::task<void> ping_loop(self_ptr self);
    io::bg_task start_close_detached();

    void fail(io::errc ec);
    void complete(write_request& req, io::errc ec);
    void send_control(opcode_e opcode, std::span<const std::byte> payload);
    void on_frame_received();
    void on_close_sent();
    bool stopped() const noexcept { return state_ == state_e::stopped; }

    io::io_transport transport_;
    io::recv_buffer recv_;
    uint32_t control_mask_;
    connection_settings_t settings_;

    std::deque<data_frame> pending_frames_;
    std::size_t pending_bytes_ = 0;
    io::wait_queue<> readers_;
    io::wait_queue<> stopped_waiters_; // woken when the connection is `stopped`
    io::event<io::executor> read_resume_ { transport_.executor() };
    bool reader_paused_ = false;

    std::deque<control_frame> control_queue_;
    std::size_t queued_pongs_ = 0; // the pongs in `control_queue_`
    write_queue write_queue_;
    write_queue in_flight_; // the request being written; empty if its waiter was destroyed meanwhile
    std::vector<std::byte> batch_; // the frames of the batch being written, only the writer touches it
    io::event<io::executor> writer_wake_ { transport_.executor() };

    io::deadline_t keepalive_deadline_;
    bool ping_outstanding_ = false;
    io::event<io::executor> pinger_wake_ { transport_.executor() };

    state_e state_ = state_e::open;
    io::errc fail_ec_ = io::errc::connection_closed; // why the connection is `stopped`, what the callers get
    io::task_group<> loops_ { transport_.executor() };
};

}
