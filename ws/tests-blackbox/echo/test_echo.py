import asyncio
import os

import pytest

from ws_helpers import free_port, run_client_against


async def echo_once(ws, data):
    await ws.send(data)
    return await asyncio.wait_for(ws.recv(), timeout=5)


def test_echo_text(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await echo_once(ws, "hello world")
        assert resp == "hello world"

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = bytes(range(256))
        resp = await echo_once(ws, data)
        assert isinstance(resp, bytes)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_binary_zeros(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = bytes(1024)
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_large_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = os.urandom(64 * 1024)
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_126_boundary(binary, manual_port, test_timeout, binary_extra_args):
    """payload length = 126: the boundary of the switch to the 2-byte length"""
    async def handler(ws):
        data = bytes(range(126))
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_127_boundary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = bytes(range(127))
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_65535_boundary(binary, manual_port, test_timeout, binary_extra_args):
    """payload length = 65535: the boundary of the switch to the 8-byte length"""
    async def handler(ws):
        data = os.urandom(65535)
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_65536_boundary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = os.urandom(65536)
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_multiple_messages(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        for i in range(10):
            data = bytes([i] * (i + 1))
            resp = await echo_once(ws, data)
            assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def test_echo_ping_transparent(binary, manual_port, test_timeout, binary_extra_args):
    """the client must transparently handle ping and reply with pong without breaking the data stream"""
    async def handler(ws):
        await ws.ping()
        data = b"after ping"
        resp = await echo_once(ws, data)
        assert resp == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args))


def _raw_frame(i: int) -> bytes:
    """An unmasked binary frame with index `i` in the payload: it is used to check order and content."""
    payload = i.to_bytes(2, "big")
    return bytes([0x82, len(payload)]) + payload


def test_echo_high_load_no_stack_overflow(binary, manual_port, test_timeout, binary_extra_args, pytestconfig):
    if pytestconfig.getoption("--emulator"):
        pytest.skip("stack-overflow threshold is stack-size dependent, not tuned for Windows/Wine")

    n_msgs = 10_000
    blob = b"".join(_raw_frame(i) for i in range(n_msgs))

    async def handler(ws):
        async def receiver():
            for i in range(n_msgs):
                data = await asyncio.wait_for(ws.recv(), timeout=5)
                assert data == i.to_bytes(2, "big"), f"mismatch at message {i}: {data!r}"

        recv_task = asyncio.create_task(receiver())
        ws.transport.write(blob)
        await recv_task

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, max(test_timeout, 15), binary_extra_args))


def test_echo_through_write_with(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        for data in (b"", b"x" * 125, os.urandom(70000), "text"):
            assert await echo_once(ws, data) == data

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout, binary_extra_args + ["--batch"]))




def test_echo_extra_header(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        assert ws.request.headers.get_all("Authorization") == ["Bearer token"]

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout,
                                   binary_extra_args + ["--header", "Authorization: Bearer token"]))


def test_echo_extra_header_does_not_replace_upgrade_headers(binary, manual_port, test_timeout, binary_extra_args):
    """Host is the header of the upgrade itself: it cannot be replaced or duplicated, including in a different case"""
    async def handler(ws):
        assert ws.request.headers.get_all("Host") == ["127.0.0.1"]

    asyncio.run(run_client_against(binary, free_port(), handler, manual_port, test_timeout,
                                   binary_extra_args + ["--header", "host: example.com"]))
