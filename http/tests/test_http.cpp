#include "gtest/gtest.h"
#include "gtest_formatter.hpp"
#include "nio/http/parse.hpp"
#include "nio/http/serialize.hpp"

using namespace nio::http;

TEST(HttpParse, SimpleGetRequest)
{
    std::string_view raw = "GET /index.html HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "User-Agent: test\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(consumed, raw.size());

    ASSERT_EQ(req.method, method_e::GET);
    ASSERT_EQ(req.path, "/index.html");
    ASSERT_EQ(req.headers.size(), 2);
    ASSERT_EQ(req.headers.at("Host"), "example.com");
    ASSERT_EQ(req.headers.at("User-Agent"), "test");
    ASSERT_TRUE(req.body.empty());
}

TEST(HttpParse, PostWithBody)
{
    std::string_view raw = "POST /submit HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Content-Length: 11\r\n"
                           "\r\n"
                           "hello=world";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(consumed, raw.size());

    ASSERT_EQ(req.method, method_e::POST);
    ASSERT_EQ(req.path, "/submit");
    ASSERT_EQ(req.headers.at("Content-Length"), "11");
    ASSERT_EQ(req.body.size(), 1);
    ASSERT_EQ(req.body[0], "hello=world");
}

TEST(HttpParse, MultipleHeaders)
{
    std::string_view raw = "GET /multi HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Accept: */*\r\n"
                           "Connection: keep-alive\r\n"
                           "X-Custom: 123\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(consumed, raw.size());

    ASSERT_EQ(req.method, method_e::GET);
    ASSERT_EQ(req.headers.size(), 4);
    ASSERT_EQ(req.headers.at("X-Custom"), "123");
}

TEST(HttpParse, ChunkedTransferEncoding)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "5\r\n"
                           "Hello\r\n"
                           "6\r\n"
                           " World\r\n"
                           "0\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(consumed, raw.size());
    ASSERT_EQ(ec, errc::ok);

    ASSERT_EQ(req.method, method_e::POST);
    ASSERT_EQ(req.path, "/chunked");
    ASSERT_EQ(req.headers.at("Transfer-Encoding"), "chunked");

    ASSERT_EQ(req.body.size(), 2);
    ASSERT_EQ(req.body[0], "Hello");
    ASSERT_EQ(req.body[1], " World");
}

TEST(HttpParse, ChunkedWithTrailers)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "4\r\n"
                           "Wiki\r\n"
                           "5\r\n"
                           "pedia\r\n"
                           "0\r\n"
                           "Expires: Wed, 21 Oct 2015 07:28:00 GMT\r\n"
                           "Cache-Control: no-cache\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(consumed, raw.size());
    ASSERT_EQ(ec, errc::ok);

    ASSERT_EQ(req.method, method_e::POST);
    ASSERT_EQ(req.path, "/chunked");

    ASSERT_EQ(req.body.size(), 2);
    ASSERT_EQ(req.body[0], "Wiki");
    ASSERT_EQ(req.body[1], "pedia");

    ASSERT_EQ(req.headers.at("Expires"), "Wed, 21 Oct 2015 07:28:00 GMT");
    ASSERT_EQ(req.headers.at("Cache-Control"), "no-cache");
}

TEST(HttpParse, EmptyChunkedBody)
{
    std::string_view raw = "POST /empty HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "0\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(ec, errc::ok);
    ASSERT_EQ(consumed, raw.size());

    ASSERT_EQ(req.method, method_e::POST);
    ASSERT_TRUE(req.body.empty());
}

TEST(HttpParse, IncompleteRequestLine)
{
    std::string_view raw = "GE";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(ec, errc::incomplete_start_line);
    ASSERT_EQ(consumed, 0);
}

TEST(HttpParse, IncompleteHeaders)
{
    std::string_view raw = "GET /index.html HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "User-Agent: test";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(ec, errc::incomplete_headers);
}

TEST(HttpParse, IncompleteBody_ContentLength)
{
    std::string_view raw = "POST /submit HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Content-Length: 11\r\n"
                           "\r\n"
                           "hello=wo";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(ec, errc::incomplete_body);
}

TEST(HttpParse, IncompleteChunkHeader)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "5";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    ASSERT_EQ(ec, errc::incomplete_transfer_body);
}

TEST(HttpParse, IncompleteChunkData)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "5\r\n"
                           "He";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);

    ASSERT_EQ(ec, errc::incomplete_transfer_body);
}

TEST(HttpParse, IncompleteChunkedWithTrailers)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "4\r\n"
                           "Wiki\r\n"
                           "0\r\n"
                           "Expires: Wed,";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);

    ASSERT_EQ(ec, errc::incomplete_trailer_headers);
}

TEST(HttpParse, InvalidMethod)
{
    std::string_view raw = "G3T /index.html HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, MissingSpaceAfterMethod)
{
    std::string_view raw = "GET/index.html HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, InvalidHttpVersion)
{
    std::string_view raw = "GET /index.html HTXP/1.1\r\n"
                           "Host: example.com\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, HeaderWithoutColon)
{
    std::string_view raw = "GET / HTTP/1.1\r\n"
                           "Host example.com\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, InvalidHeaderContinuation)
{
    std::string_view raw = "GET / HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           " bad-header: oops\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, InvalidChunkSize)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "XYZ\r\n"
                           "Hello\r\n"
                           "0\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, ChunkMissingCRLF)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "5\r\n"
                           "Hello"
                           "0\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, DuplicateHostHeader)
{
    std::string_view raw = "GET / HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Host: bad.com\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, EmptyInput)
{
    std::string_view raw;
    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::incomplete_start_line);
    EXPECT_EQ(consumed, 0);
}

TEST(HttpParse, HeadRequest_NoBody)
{
    std::string_view raw = "HEAD /ping HTTP/1.1\r\nHost: example.com\r\n\r\n";
    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);

    EXPECT_EQ(ec, errc::ok);
    EXPECT_EQ(req.method, method_e::HEAD);
    EXPECT_TRUE(req.body.empty());
}

TEST(HttpParse, OptionsRequest)
{
    std::string_view raw = "OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n";
    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);

    EXPECT_EQ(req.method, method_e::OPTIONS);
    EXPECT_EQ(req.path, "*");
}

TEST(HttpParse, IncompleteTrailerEnding)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "0\r\n"
                           "X-Test: ok\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);

    EXPECT_EQ(ec, errc::incomplete_trailer_headers);
}

TEST(HttpParse, IncompleteRequestLineCRLF)
{
    std::string_view raw = "GET /index HTTP/1.1\r";
    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::incomplete_start_line);
}

TEST(HttpParse, ConflictingContentLengthAndTransferEncoding)
{
    std::string_view raw = "POST /data HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Content-Length: 10\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, GarbageAfterChunkedEnd)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "5\r\nHello\r\n0\r\n\r\nXYZ";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;

    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::ok);

    EXPECT_EQ(consumed, raw.size() - 3);

    ASSERT_EQ(req.body.size(), 1);
    EXPECT_EQ(req.body[0], "Hello");

    std::string_view leftover = raw.substr(consumed);
    EXPECT_EQ(leftover, "XYZ");
}

TEST(HttpParse, BadHttpVersion)
{
    std::string_view raw = "GET /index HTTX/1.1\r\nHost: ex.com\r\n\r\n";
    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpSerialize, SimpleGetRequest)
{
    request_view req {};
    req.method = method_e::GET;
    req.path = "/index.html";
    req.headers = { { "Host", "example.com" }, { "User-Agent", "test" } };

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    ASSERT_EQ(ec, errc::ok);

    std::string_view serialized_request(reinterpret_cast<char*>(buffer.data()), written);
    ASSERT_EQ(serialized_request, "GET /index.html HTTP/1.1\r\n"
                                  "Host: example.com\r\n"
                                  "User-Agent: test\r\n"
                                  "\r\n");
}

TEST(HttpSerialize, PostWithBody)
{
    request_view req {};
    req.method = method_e::POST;
    req.path = "/submit";
    req.headers = {
        { "Host", "example.com" },
    };
    req.body = { "hello=world" };

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    ASSERT_EQ(ec, errc::ok);

    std::string_view serialized_request(reinterpret_cast<char*>(buffer.data()), written);
    ASSERT_EQ(serialized_request, "POST /submit HTTP/1.1\r\n"
                                  "Content-Length: 11\r\n"
                                  "Host: example.com\r\n"
                                  "\r\n"
                                  "hello=world");
}

TEST(HttpSerialize, InvalidHeadersKey)
{
    request_view req {};
    req.method = method_e::GET;
    req.path = "/index.html";
    req.headers = { { "Host", "example.com" }, { "X-Custom\x80", "invalid_header" } };

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpSerialize, ManuallySetContentLength)
{
    request_view req {};
    req.method = method_e::POST;
    req.path = "/submit";
    req.headers = { { "Host", "example.com" }, { "Content-Length", "11" } };
    req.body = { "hello=world" };

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpSerialize, ManuallySetTransferEncoding)
{
    request_view req {};
    req.method = method_e::POST;
    req.path = "/submit";
    req.headers = { { "Host", "example.com" }, { "Transfer-Encoding", "chunked" } };
    req.body = { "hello=world" };

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpSerialize, HeadersMapValidation)
{
    request_view req {};
    req.method = method_e::GET;
    req.path = "/multi";
    req.headers = { { "Host", "example.com" }, { "Accept", "*/*" }, { "Connection", "keep-alive" }, { "X-Custom", "123" } };

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    ASSERT_EQ(ec, errc::ok);

    std::string_view serialized_request(reinterpret_cast<char*>(buffer.data()), written);
    std::string_view expected("GET /multi HTTP/1.1\r\n"
                              "Accept: */*\r\n"
                              "Connection: keep-alive\r\n"
                              "Host: example.com\r\n"
                              "X-Custom: 123\r\n"
                              "\r\n");
    ASSERT_EQ(serialized_request, expected);
}

TEST(HttpSerialize, EmptyInput)
{
    request_view req {};
    req.method = method_e::GET;
    req.path = "/";

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    ASSERT_EQ(ec, errc::ok);

    std::string_view serialized_request(reinterpret_cast<char*>(buffer.data()), written);
    ASSERT_EQ(serialized_request, "GET / HTTP/1.1\r\n\r\n");
}

TEST(HttpSerialize, BodyChunkedMerge)
{
    request_view req {};
    req.method = method_e::POST;
    req.path = "/submit";
    req.headers = { { "Host", "example.com" } };
    req.body = { "Hello", " ", "World", "!" };

    std::size_t written = 0;
    errc ec = errc::ok;
    std::vector<std::byte> buffer(256);

    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    ASSERT_EQ(ec, errc::ok);

    std::string_view serialized_request(reinterpret_cast<char*>(buffer.data()), written);

    ASSERT_EQ(serialized_request, "POST /submit HTTP/1.1\r\n"
                                  "Content-Length: 12\r\n"
                                  "Host: example.com\r\n"
                                  "\r\n"
                                  "Hello World!");
}

TEST(HttpParse, ChunkWithCrlfInside)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "7;name=value\r\n"
                           "a\r\nb\r\nc\r\n"
                           "0\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);

    EXPECT_EQ(ec, errc::ok);
    EXPECT_EQ(consumed, raw.size());
    EXPECT_EQ(req.body, (std::vector<std::string_view> { "a\r\nb\r\nc" }));
}

TEST(HttpParse, ChunkSizeOverflow)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "fffffffffffffffffffff\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, ChunkSizeMaxIsIncomplete)
{
    std::string_view raw = "POST /chunked HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: chunked\r\n"
                           "\r\n"
                           "ffffffffffffffff\r\n"
                           "abc";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::incomplete_transfer_body);
}

TEST(HttpParse, UnsupportedTransferCoding)
{
    std::string_view raw = "POST /data HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Transfer-Encoding: gzip, chunked\r\n"
                           "\r\n";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, InvalidContentLength)
{
    std::string_view raw = "POST /data HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Content-Length: 1x\r\n"
                           "\r\n"
                           "1x";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParse, DuplicateContentLength)
{
    std::string_view raw = "POST /data HTTP/1.1\r\n"
                           "Host: example.com\r\n"
                           "Content-Length: 1\r\n"
                           "content-length: 2\r\n"
                           "\r\n"
                           "12";

    request_view req {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_request_inplace(raw, consumed, req, ec);
    EXPECT_EQ(ec, errc::invalid);
}

TEST(HttpParseResponse, RepeatedFieldKeepsFirst)
{
    std::string_view raw = "HTTP/1.1 302 Found\r\n"
                           "Location: https://other.example.com/connect\r\n"
                           "Set-Cookie: a=1\r\n"
                           "Set-Cookie: b=2\r\n"
                           "Content-Length: 0\r\n"
                           "\r\n";

    response_view resp {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_response_inplace(raw, consumed, resp, ec);

    EXPECT_EQ(ec, errc::ok);
    EXPECT_EQ(consumed, raw.size());
    EXPECT_EQ(resp.code, 302);
    EXPECT_EQ(resp.reason_phrase, "Found");
    EXPECT_EQ(resp.headers,
        (headers_view_t {
            { "Location", "https://other.example.com/connect" },
            { "Set-Cookie", "a=1" },
            { "Content-Length", "0" },
        }));
    EXPECT_EQ(resp.body, (std::vector<std::string_view> { "" }));
}

TEST(HttpParseResponse, StatusLineWithoutReason)
{
    std::string_view raw = "HTTP/1.1 404\r\n"
                           "Content-Length: 2\r\n"
                           "\r\n"
                           "no";

    response_view resp {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_response_inplace(raw, consumed, resp, ec);

    EXPECT_EQ(ec, errc::ok);
    EXPECT_EQ(resp.code, 404);
    EXPECT_EQ(resp.reason_phrase, "");
    EXPECT_EQ(resp.body, (std::vector<std::string_view> { "no" }));
}

TEST(HttpParseResponse, InvalidStatusCode)
{
    for (std::string_view raw : { "HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.1 abc OK\r\n\r\n", "HTTP/1.1 099 OK\r\n\r\n", "HTTP/1.0 200 OK\r\n\r\n" }) {
        response_view resp {};
        std::size_t consumed = 0;
        errc ec = errc::ok;
        parse_response_inplace(raw, consumed, resp, ec);
        EXPECT_EQ(ec, errc::invalid) << raw;
    }
}

TEST(HttpParseResponse, NoBodyFor304)
{
    std::string_view raw = "HTTP/1.1 304 Not Modified\r\n"
                           "Content-Length: 100\r\n"
                           "\r\n"
                           "HTTP/1.1 200 OK\r\n";

    response_view resp {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_response_inplace(raw, consumed, resp, ec);

    EXPECT_EQ(ec, errc::ok);
    EXPECT_EQ(raw.substr(consumed), "HTTP/1.1 200 OK\r\n");
    EXPECT_EQ(resp.body, (std::vector<std::string_view> {}));
}

TEST(HttpParseResponse, IncompleteBody)
{
    std::string_view raw = "HTTP/1.1 200 OK\r\n"
                           "Content-Length: 10\r\n"
                           "\r\n"
                           "12345";

    response_view resp {};
    std::size_t consumed = 0;
    errc ec = errc::ok;
    parse_response_inplace(raw, consumed, resp, ec);

    EXPECT_EQ(ec, errc::incomplete_body);
    EXPECT_EQ(consumed, 0);
}

TEST(HttpSerialize, SizeofIsExact)
{
    request_view req {};
    req.method = method_e::POST;
    req.path = "/submit";
    req.headers = { { "Host", "example.com" }, { "Accept", "*/*" } };
    req.body = { "hello", "=world" };

    std::vector<std::byte> buffer(request_sizeof(req));
    std::size_t written = 0;
    errc ec = errc::ok;
    inplace_serialize_request(req, std::span<std::byte>(buffer), written, ec);
    EXPECT_EQ(std::pair(ec, written), std::pair(errc::ok, buffer.size()));

    response_view resp {};
    resp.code = 302;
    resp.reason_phrase = "Found";
    resp.headers = { { "Location", "https://example.com/" } };
    resp.body = { "moved" };

    buffer.assign(response_sizeof(resp), std::byte {});
    inplace_serialize_response(resp, std::span<std::byte>(buffer), written, ec);
    EXPECT_EQ(std::pair(ec, written), std::pair(errc::ok, buffer.size()));
}
