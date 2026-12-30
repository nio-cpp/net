#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

#include <nio/core/memory/buffer_utils.hpp>
#include <nio/ws/utils/frame.hpp>

namespace nio::ws
{

// Not ok: `out` is left as it was
inline errc append_frame(core::appendable_buffer_ref out, opcode_e opcode, std::span<const std::byte> payload, uint32_t mask)
{
    const frame_view frame { .opcode = opcode, .data = std::span(const_cast<std::byte*>(payload.data()), payload.size()) };
    const std::size_t old_size = out.size();
    const std::size_t frame_size = frame_sizeof(frame, mask) + payload.size();

    out.resize(old_size + frame_size);
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(std::span(out.data() + old_size, frame_size), encoded, frame, mask, ec);
    if (ec != ok)
        out.resize(old_size);
    return ec;
}

// Frames that go to the transport in one write
struct frame_writer
{
    frame_writer(core::appendable_buffer_ref buffer, uint32_t mask) noexcept
        : buffer_(buffer)
        , mask_(mask)
    {
    }

    // A close frame is refused: the connection is closed with close() only. Not ok: nothing is added
    errc append(opcode_e opcode, std::span<const std::byte> payload)
    {
        if (opcode == opcode_e::close)
            return invalid;
        return append_frame(buffer_, opcode, payload, mask_);
    }

    std::size_t size() { return buffer_.size(); }

private:
    core::appendable_buffer_ref buffer_;
    uint32_t mask_;
};

using frame_filler_cref = aa::cref<aa::call<void(frame_writer&) const noexcept>>;

}
