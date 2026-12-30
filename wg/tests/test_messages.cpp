#include <array>
#include <vector>

#include <nio/wg/messages.hpp>

#include <gtest/gtest.h>

#include "hex.hpp"

using namespace nio::wg;

namespace
{

// every field gets its own byte, so a field at a wrong offset shows up
template <std::size_t N>
std::array<std::byte, N> filled(unsigned char value)
{
    std::array<std::byte, N> out;
    out.fill(static_cast<std::byte>(value));
    return out;
}

template <std::size_t N>
std::string hex_at(std::span<const std::byte> bytes, std::size_t offset)
{
    return to_hex(bytes.subspan(offset, N));
}

}

TEST(Messages, InitiationLayout)
{
    initiation_t m;
    m.sender_index = 0x11223344;
    m.ephemeral = filled<key_size>(0xe0);
    m.encrypted_static = filled<key_size + aead_tag_size>(0x5a);
    m.encrypted_timestamp = filled<tai64n_size + aead_tag_size>(0x7a);
    m.mac1 = filled<mac_size>(0x01);
    m.mac2 = filled<mac_size>(0x02);

    std::array<std::byte, initiation_size> out;
    write(m, out);

    EXPECT_EQ(hex_at<4>(out, 0), "01000000");
    EXPECT_EQ(hex_at<4>(out, 4), "44332211");
    EXPECT_EQ(out[8], std::byte { 0xe0 });
    EXPECT_EQ(out[40], std::byte { 0x5a });
    EXPECT_EQ(out[87], std::byte { 0x5a });
    EXPECT_EQ(out[88], std::byte { 0x7a });
    EXPECT_EQ(out[initiation_t::mac1_offset], std::byte { 0x01 });
    EXPECT_EQ(out[initiation_t::mac2_offset], std::byte { 0x02 });

    EXPECT_EQ(parse_initiation(out), m);
}

TEST(Messages, ResponseLayout)
{
    response_t m;
    m.sender_index = 0x01020304;
    m.receiver_index = 0x11223344;
    m.ephemeral = filled<key_size>(0xe0);
    m.encrypted_nothing = filled<aead_tag_size>(0x7a);
    m.mac1 = filled<mac_size>(0x01);
    m.mac2 = filled<mac_size>(0x02);

    std::array<std::byte, response_size> out;
    write(m, out);

    EXPECT_EQ(hex_at<4>(out, 0), "02000000");
    EXPECT_EQ(hex_at<4>(out, 4), "04030201");
    EXPECT_EQ(hex_at<4>(out, 8), "44332211");
    EXPECT_EQ(out[12], std::byte { 0xe0 });
    EXPECT_EQ(out[44], std::byte { 0x7a });
    EXPECT_EQ(out[response_t::mac1_offset], std::byte { 0x01 });
    EXPECT_EQ(out[response_t::mac2_offset], std::byte { 0x02 });

    EXPECT_EQ(parse_response(out), m);
}

TEST(Messages, CookieReplyLayout)
{
    cookie_reply_t m;
    m.receiver_index = 0x11223344;
    m.nonce = filled<cookie_nonce_size>(0x99);
    m.encrypted_cookie = filled<mac_size + aead_tag_size>(0xcc);

    std::array<std::byte, cookie_reply_size> out;
    write(m, out);

    EXPECT_EQ(hex_at<4>(out, 0), "03000000");
    EXPECT_EQ(hex_at<4>(out, 4), "44332211");
    EXPECT_EQ(out[8], std::byte { 0x99 });
    EXPECT_EQ(out[32], std::byte { 0xcc });

    EXPECT_EQ(parse_cookie_reply(out), m);
}

TEST(Messages, TransportHeaderLayout)
{
    const transport_header_t h { .receiver_index = 0x11223344, .counter = 0x0102030405060708 };

    std::vector<std::byte> datagram(keepalive_size);
    write(h, std::span(datagram).first<transport_header_size>());

    EXPECT_EQ(hex_at<16>(datagram, 0), "04000000443322110807060504030201");
    EXPECT_EQ(parse_transport_header(datagram), h);
}

TEST(Messages, TypeNeedsTheSizeOfThatType)
{
    std::array<std::byte, initiation_size> initiation;
    write(initiation_t {}, initiation);
    EXPECT_EQ(message_type(initiation), message_type_e::initiation);
    EXPECT_EQ(message_type(std::span(initiation).first(initiation_size - 1)), std::nullopt);

    std::vector<std::byte> bigger(initiation.begin(), initiation.end());
    bigger.push_back(std::byte {});
    EXPECT_EQ(message_type(bigger), std::nullopt);

    // a transport message is a header and a tag at least
    std::vector<std::byte> transport(keepalive_size);
    write(transport_header_t {}, std::span(transport).first<transport_header_size>());
    EXPECT_EQ(message_type(transport), message_type_e::transport);
    EXPECT_EQ(message_type(std::span(transport).first(keepalive_size - 1)), std::nullopt);
    transport.resize(1500);
    EXPECT_EQ(message_type(transport), message_type_e::transport);
}

TEST(Messages, NotAMessage)
{
    std::array<std::byte, initiation_size> datagram;
    write(initiation_t {}, datagram);

    EXPECT_EQ(message_type(std::span(datagram).first(3)), std::nullopt);
    EXPECT_FALSE(parse_response(datagram));

    datagram[2] = std::byte { 1 }; // a reserved byte
    EXPECT_EQ(message_type(datagram), std::nullopt);
    EXPECT_FALSE(parse_initiation(datagram));

    datagram[2] = std::byte { 0 };
    datagram[0] = std::byte { 5 };
    EXPECT_EQ(message_type(datagram), std::nullopt);
}
