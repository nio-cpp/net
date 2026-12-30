#include <array>
#include <cstring>
#include <vector>

#include "gtest/gtest.h"
#include "nio/ws/utils/batch.hpp"
#include "nio/ws/utils/frame.hpp"

namespace
{

using namespace nio::ws;

std::vector<std::byte> encode_text(std::string_view text, uint32_t mask = 0)
{
    std::vector<std::byte> data(text.size());
    std::memcpy(data.data(), text.data(), text.size());

    frame_view fv { .opcode = opcode_e::text, .data = data };
    std::vector<std::byte> buf(frame_sizeof(fv, mask) + fv.data.size());
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, mask, ec);
    EXPECT_EQ(ec, ok);
    buf.resize(encoded);
    return buf;
}

}

namespace
{

// RFC 6455 5.3: https://www.rfc-editor.org/rfc/rfc6455#section-5.3
constexpr void xor_bytewise(std::span<std::byte> data, uint32_t mask)
{
    std::array<std::byte, 4> key;
    nio::core::store_be<uint32_t>(key, mask);
    for (std::size_t i = 0; i < data.size(); ++i)
        data[i] ^= key[i % 4];
}

template <std::size_t N>
constexpr bool masks_bytewise(uint32_t mask)
{
    std::array<std::byte, N> data;
    for (std::size_t i = 0; i < N; ++i)
        data[i] = std::byte(i * 37);
    std::array<std::byte, N> expected = data;

    xor_bytewise(expected, mask);
    inplace_xor_data(data, mask);
    return data == expected;
}

// shorter than a chunk, exactly a chunk, chunks and a tail
static_assert(masks_bytewise<3>(0xDEADBEEF));
static_assert(masks_bytewise<8>(0xDEADBEEF));
static_assert(masks_bytewise<21>(0xDEADBEEF));
static_assert(masks_bytewise<21>(0));

constexpr bool round_trips(uint32_t mask)
{
    std::array<std::byte, 130> payload;
    for (std::size_t i = 0; i < payload.size(); ++i)
        payload[i] = std::byte(i);
    const std::array<std::byte, 130> original = payload;

    std::array<std::byte, 2 + 2 + 4 + 130> buf;
    std::size_t encoded = 0;
    errc ec = invalid;
    encode_frame_inplace(buf, encoded, frame_view { .opcode = opcode_e::binary, .data = payload }, mask, ec);
    if (ec != ok || encoded != 2 + 2 + mask_sizeof(mask) + payload.size())
        return false;

    frame_view frame;
    std::size_t consumed = 0;
    decode_frame_inplace(std::span(buf).first(encoded), consumed, frame, ec);
    return ec == ok && consumed + frame.data.size() == encoded && std::ranges::equal(frame.data, original);
}

static_assert(round_trips(0));
static_assert(round_trips(0xDEADBEEF));

}

TEST(MaskData, MatchesBytewiseAtAnyLengthAndAlignment)
{
    std::vector<std::byte> storage(64 + 8);
    for (std::size_t i = 0; i < storage.size(); ++i)
        storage[i] = std::byte(i * 37);

    // the 8-byte chunks are loaded and stored at any address: the payload follows a header of 2 to 14 bytes
    for (std::size_t offset = 0; offset < 8; ++offset) {
        for (std::size_t size = 0; size <= 64; ++size) {
            std::vector<std::byte> data = storage;
            std::vector<std::byte> expected = storage;
            inplace_xor_data(std::span(data).subspan(offset, size), 0xDEADBEEF);
            xor_bytewise(std::span(expected).subspan(offset, size), 0xDEADBEEF);
            ASSERT_EQ(data, expected) << "offset " << offset << ", size " << size;
        }
    }
}

TEST(EncodeFrame, SimpleTextNoMask)
{
    std::string payload = "Hello";
    auto buf = encode_text(payload, 0);

    EXPECT_EQ(buf.size(), 7u);
    EXPECT_EQ((uint8_t) buf[0], 0x81u);
    EXPECT_EQ((uint8_t) buf[1], 0x05u);
    EXPECT_EQ(std::string_view((char*) buf.data() + 2, 5), payload);
}

TEST(EncodeFrame, SimpleTextWithMask)
{
    std::string payload = "Hi";
    const uint32_t mask = 0x12345678;

    std::vector<std::byte> data(payload.size());
    std::memcpy(data.data(), payload.data(), payload.size());
    frame_view fv { .opcode = opcode_e::text, .data = data };

    std::vector<std::byte> buf(frame_sizeof(fv, mask) + fv.data.size());
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, mask, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(encoded, 2u + 4u + 2u);
    EXPECT_EQ((uint8_t) buf[1] & 0x80, 0x80u);
}

TEST(EncodeFrame, ExtendedPayload16)
{
    std::vector<std::byte> payload(200, std::byte { 0xAB });
    frame_view fv { .opcode = opcode_e::binary, .data = payload };
    std::vector<std::byte> buf(frame_sizeof(fv, 0) + fv.data.size());
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, 0, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(encoded, 2u + 2u + 200u);
    EXPECT_EQ((uint8_t) buf[1], 126u);
    uint16_t ext = ((uint16_t) (uint8_t) buf[2] << 8) | (uint8_t) buf[3];
    EXPECT_EQ(ext, 200u);
}

TEST(EncodeFrame, ExtendedPayload64)
{
    std::vector<std::byte> payload(70000, std::byte { 0x01 });
    frame_view fv { .opcode = opcode_e::binary, .data = payload };
    std::vector<std::byte> buf(frame_sizeof(fv, 0) + fv.data.size());
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, 0, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(encoded, 2u + 8u + 70000u);
    EXPECT_EQ((uint8_t) buf[1], 127u);
}

TEST(EncodeFrame, EmptyPayload)
{
    std::vector<std::byte> payload;
    frame_view fv { .opcode = opcode_e::text, .data = payload };
    std::vector<std::byte> buf(frame_sizeof(fv, 0) + fv.data.size());
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, 0, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(encoded, 2u);
}

TEST(EncodeFrame, ContinuationReturnsError)
{
    std::vector<std::byte> payload(4, std::byte { 0 });
    frame_view fv { .opcode = opcode_e::continuation, .data = payload };
    std::vector<std::byte> buf(64);
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, 0, ec);

    EXPECT_EQ(ec, continuation_not_supported);
}

TEST(EncodeFrame, ControlFrameTooLargeReturnsError)
{
    std::vector<std::byte> payload(126, std::byte { 0 });
    frame_view fv { .opcode = opcode_e::ping, .data = payload };
    std::vector<std::byte> buf(256);
    std::size_t encoded = 0;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, 0, ec);

    EXPECT_EQ(ec, control_frame_too_large);
}

TEST(EncodeFrame, BufferTooSmall)
{
    std::vector<std::byte> payload(100, std::byte { 0 });
    frame_view fv { .opcode = opcode_e::binary, .data = payload };
    std::vector<std::byte> buf(10);
    std::size_t encoded = 5;
    errc ec = ok;
    encode_frame_inplace(buf, encoded, fv, 0, ec);

    EXPECT_EQ(std::pair(ec, encoded), std::pair(buffer_too_small, std::size_t { 0 }));
}

TEST(DecodeFrame, SimpleTextNoMask)
{
    auto buf = encode_text("Hello");

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = invalid;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(frame.opcode, opcode_e::text);
    EXPECT_EQ(consumed, 2u); // header only, the payload is not counted in consumed
    EXPECT_EQ(std::string_view((char*) frame.data.data(), frame.data.size()), "Hello");
}

TEST(DecodeFrame, TextWithMask)
{
    const uint32_t mask = 0xDEADBEEF;
    const std::string text = "World";

    std::vector<std::byte> data(text.size());
    std::memcpy(data.data(), text.data(), text.size());
    frame_view fv { .opcode = opcode_e::text, .data = data };
    std::vector<std::byte> encoded_buf(frame_sizeof(fv, mask) + fv.data.size());
    std::size_t enc = 0;
    errc enc_ec = ok;
    encode_frame_inplace(encoded_buf, enc, fv, mask, enc_ec);
    ASSERT_EQ(enc_ec, ok);
    encoded_buf.resize(enc);

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = invalid;
    decode_frame_inplace(encoded_buf, consumed, frame, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(frame.opcode, opcode_e::text);
    EXPECT_EQ(std::string_view((char*) frame.data.data(), frame.data.size()), text);
}

TEST(DecodeFrame, BinaryRoundTrip)
{
    std::vector<std::byte> payload(300);
    for (std::size_t i = 0; i < payload.size(); ++i)
        payload[i] = std::byte(i & 0xFF);

    frame_view fv { .opcode = opcode_e::binary, .data = payload };
    std::vector<std::byte> buf(frame_sizeof(fv, 0) + fv.data.size());
    std::size_t enc = 0;
    errc enc_ec = ok;
    encode_frame_inplace(buf, enc, fv, 0, enc_ec);
    ASSERT_EQ(enc_ec, ok);
    buf.resize(enc);

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = invalid;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(frame.opcode, opcode_e::binary);
    ASSERT_EQ(frame.data.size(), payload.size());
    EXPECT_EQ(std::memcmp(frame.data.data(), payload.data(), payload.size()), 0);
}

TEST(DecodeFrame, FinalContinuationNotSupported)
{
    std::vector<std::byte> buf = { std::byte { 0x80 }, std::byte { 0x00 } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, continuation_not_supported);
}

TEST(DecodeFrame, IncompleteHeader)
{
    std::vector<std::byte> buf = { std::byte { 0x81 } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, incomplete_header);
}

TEST(DecodeFrame, IncompleteExtendedSize)
{
    std::vector<std::byte> buf = { std::byte { 0x81 }, std::byte { 126 } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, incomplete_extended_size);
}

TEST(DecodeFrame, IncompleteMask)
{
    std::vector<std::byte> buf = { std::byte { 0x81 }, std::byte { 0x80 }, std::byte { 0xAA }, std::byte { 0xBB } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, incomplete_mask);
}

TEST(DecodeFrame, IncompleteData)
{
    std::vector<std::byte> buf = { std::byte { 0x81 }, std::byte { 10 },
        std::byte { 0x41 }, std::byte { 0x42 }, std::byte { 0x43 } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, incomplete_data);
}

TEST(DecodeFrame, NotFinalFrame)
{
    std::vector<std::byte> buf = {
        std::byte { 0x01 },
        std::byte { 0x03 },
        std::byte { 'a' }, std::byte { 'b' }, std::byte { 'c' }
    };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, not_final_frame);
}

TEST(DecodeFrame, BadOpcode)
{
    std::vector<std::byte> buf = {
        std::byte { 0x83 },
        std::byte { 0x00 }
    };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, bad_opcode);
}

TEST(DecodeFrame, PartialFrameInLargerBuffer)
{
    auto buf = encode_text("AB");
    buf.push_back(std::byte { 0xFF });
    buf.push_back(std::byte { 0xFF });

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = invalid;
    decode_frame_inplace(buf, consumed, frame, ec);

    EXPECT_EQ(ec, ok);
    EXPECT_EQ(consumed, 2u);
    EXPECT_EQ(std::string_view((char*) frame.data.data(), frame.data.size()), "AB");
}

TEST(DecodeFrame, TooLargeIsKnownFromTheHeader)
{
    // 64-bit length 2^40
    std::vector<std::byte> buf = { std::byte { 0x82 }, std::byte { 127 },
        std::byte { 0 }, std::byte { 0 }, std::byte { 1 }, std::byte { 0 }, std::byte { 0 }, std::byte { 0 }, std::byte { 0 }, std::byte { 0 } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec, 1024);
    EXPECT_EQ(ec, frame_too_large);

    decode_frame_inplace(buf, consumed, frame, ec);
    EXPECT_EQ(ec, incomplete_data);
}

TEST(DecodeFrame, AtTheLimitIsAccepted)
{
    std::vector<std::byte> buf = encode_text("abcd");

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec, 4);
    EXPECT_EQ(ec, ok);
    EXPECT_EQ(frame.data.size(), 4u);

    decode_frame_inplace(buf, consumed, frame, ec, 3);
    EXPECT_EQ(ec, frame_too_large);
}

TEST(DecodeFrame, ReservedBitsAreIgnored)
{
    std::vector<std::byte> buf = { std::byte { 0xC1 }, std::byte { 2 }, std::byte { 'h' }, std::byte { 'i' } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = invalid;
    decode_frame_inplace(buf, consumed, frame, ec);
    EXPECT_EQ(ec, ok);
    EXPECT_EQ(std::string_view((char*) frame.data.data(), frame.data.size()), "hi");
}

TEST(DecodeFrame, LongControlFrameIsRejectedFromTheHeader)
{
    std::vector<std::byte> buf = { std::byte { 0x89 }, std::byte { 126 }, std::byte { 0 }, std::byte { 126 } };

    frame_view frame;
    std::size_t consumed = 0;
    errc ec = ok;
    decode_frame_inplace(buf, consumed, frame, ec);
    EXPECT_EQ(ec, control_frame_too_large);
}

TEST(FrameWriter, CloseIsNotAddedToABatch)
{
    std::vector<std::byte> out;
    frame_writer writer(out, 0);

    EXPECT_EQ(writer.append(opcode_e::close, {}), invalid);
    EXPECT_TRUE(out.empty());
    EXPECT_EQ(writer.append(opcode_e::ping, {}), ok);
    EXPECT_EQ(out.size(), 2u);
}
