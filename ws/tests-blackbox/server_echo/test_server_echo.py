import asyncio
import base64
import hashlib
import json
import os

import pytest
import websockets

from ws_helpers import free_port, run_against_server, stop_process, wait_listening

async def _raw_upgrade_response(port: int, headers: dict[str, str]) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        lines = ["GET /echo HTTP/1.1"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        lines += ["", ""]
        writer.write("\r\n".join(lines).encode())
        await writer.drain()
        return await asyncio.wait_for(reader.read(4096), timeout=5)
    finally:
        writer.close()
        await writer.wait_closed()

async def _raw_upgrade(port: int, headers: dict[str, str]) -> int:
    response = await _raw_upgrade_response(port, headers)
    if not response:
        return 0
    first_line = response.split(b"\r\n")[0].decode()
    parts = first_line.split()
    return int(parts[1]) if len(parts) >= 2 else 0

def _valid_headers() -> dict[str, str]:
    key = base64.b64encode(b"0123456789abcdef").decode()
    return {
        "Host": "127.0.0.1",
        "Upgrade": "websocket",
        "Connection": "Upgrade",
        "Sec-WebSocket-Key": key,
        "Sec-WebSocket-Version": "13",
    }


async def _run_server(binary, port, binary_extra_args, coro):
    proc = await asyncio.create_subprocess_exec(
        *binary, "--port", str(port), *binary_extra_args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        await wait_listening(port, proc)
        await coro(port)
    finally:
        await stop_process(proc)

async def _run_invalid_handshake(binary: list[str], port: int, bad_headers: dict[str, str],
                                  extra_args: list, timeout: float):
    proc = await asyncio.create_subprocess_exec(
        *binary, "--port", str(port), *extra_args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        await wait_listening(port, proc)

        status = await asyncio.wait_for(_raw_upgrade(port, bad_headers), timeout=timeout)
        assert status != 101, f"expected rejection but got {status}"
    finally:
        await stop_process(proc)



def test_echo_text(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        await ws.send("hello world")
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == "hello world"

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = bytes(range(256))
        await ws.send(data)
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert isinstance(resp, bytes)
        assert resp == data

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_large_binary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = os.urandom(64 * 1024)
        await ws.send(data)
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == data

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


_BATCH_SIZES = [0, 1, 100, 125, 126, 1500, 65535, 65536]


def _frame_size(payload: int) -> int:
    """An unmasked frame on the wire: the header with the extended length, then the payload."""
    return 2 + (0 if payload < 126 else 2 if payload < 65536 else 8) + payload


def _expected_batches(count: int, limit: int) -> int:
    """The batches of send_batch() in main.cpp: frames go into one until it reaches `limit` bytes."""
    batches = sent = 0
    while sent < count:
        size = 0
        while True:
            size += _frame_size(_BATCH_SIZES[sent % len(_BATCH_SIZES)])
            sent += 1
            if sent == count or size >= limit:
                break
        batches += 1
    return batches


def _batch_payload(i: int) -> bytes:
    return bytes((i + j) % 251 for j in range(_BATCH_SIZES[i % len(_BATCH_SIZES)]))


@pytest.mark.parametrize("limit", [1, 4096, 1 << 20])
def test_write_with_keeps_order_and_content(binary, manual_port, test_timeout, binary_extra_args, limit):
    count = 200

    async def handler(ws):
        await ws.send(json.dumps({"command": "batch", "count": count, "limit": limit}))
        for i in range(count):
            frame = await asyncio.wait_for(ws.recv(), timeout=5)
            assert frame == _batch_payload(i), f"frame {i}"
        batches = json.loads(await asyncio.wait_for(ws.recv(), timeout=5))["batches"]
        assert batches == _expected_batches(count, limit)

    asyncio.run(run_against_server(binary, free_port(), "/batch", handler, manual_port, test_timeout, binary_extra_args))


def test_write_with_does_not_add_an_invalid_frame(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        await ws.send(json.dumps({"command": "invalid"}))
        assert await asyncio.wait_for(ws.recv(), timeout=5) == bytes([1] * 10)
        assert await asyncio.wait_for(ws.recv(), timeout=5) == bytes([2] * 20)
        assert json.loads(await asyncio.wait_for(ws.recv(), timeout=5)) == {"rejected": True}

    asyncio.run(run_against_server(binary, free_port(), "/batch", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_multiple_messages(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        for i in range(10):
            data = bytes([i] * (i + 1))
            await ws.send(data)
            resp = await asyncio.wait_for(ws.recv(), timeout=5)
            assert resp == data

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_126_boundary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = bytes(range(126))
        await ws.send(data)
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == data

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_65535_boundary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = os.urandom(65535)
        await ws.send(data)
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == data

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_echo_65536_boundary(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        data = os.urandom(65536)
        await ws.send(data)
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == data

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


def test_unknown_path_returns_404(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        pass

    with pytest.raises(Exception):
        asyncio.run(run_against_server(binary, free_port(), "/unknown", handler, manual_port, test_timeout, binary_extra_args))


def test_ping_transparent(binary, manual_port, test_timeout, binary_extra_args):
    """the server must transparently reply to ping without breaking the data stream"""
    async def handler(ws):
        await ws.ping()
        await ws.send(b"after ping")
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == b"after ping"

    asyncio.run(run_against_server(binary, free_port(), "/echo", handler, manual_port, test_timeout, binary_extra_args))


@pytest.mark.parametrize("path", ["/leave", "/throw"])
def test_handler_left_without_close(binary, manual_port, test_timeout, binary_extra_args, path):
    """The handler left without close(): its last copy of the connection is gone, so the server closes it"""
    async def handler(ws):
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == "bye"
        with pytest.raises(websockets.exceptions.ConnectionClosed):
            await asyncio.wait_for(ws.recv(), timeout=5)
        assert ws.close_code == 1005  # the close of the server has no body

    asyncio.run(run_against_server(binary, free_port(), path, handler, manual_port, test_timeout, binary_extra_args))


def _invalid_handshake_test(binary, test_timeout, binary_extra_args, bad_headers):
    asyncio.run(_run_invalid_handshake(binary, free_port(), bad_headers, binary_extra_args, test_timeout))


def test_handshake_missing_upgrade_header(binary, manual_port, test_timeout, binary_extra_args):
    headers = _valid_headers()
    del headers["Upgrade"]
    _invalid_handshake_test(binary, test_timeout, binary_extra_args, headers)


def test_handshake_wrong_upgrade_value(binary, manual_port, test_timeout, binary_extra_args):
    headers = _valid_headers()
    headers["Upgrade"] = "http"
    _invalid_handshake_test(binary, test_timeout, binary_extra_args, headers)


def test_handshake_missing_connection_header(binary, manual_port, test_timeout, binary_extra_args):
    headers = _valid_headers()
    del headers["Connection"]
    _invalid_handshake_test(binary, test_timeout, binary_extra_args, headers)


def test_handshake_wrong_connection_value(binary, manual_port, test_timeout, binary_extra_args):
    headers = _valid_headers()
    headers["Connection"] = "keep-alive"
    _invalid_handshake_test(binary, test_timeout, binary_extra_args, headers)


def test_handshake_missing_version_header(binary, manual_port, test_timeout, binary_extra_args):
    headers = _valid_headers()
    del headers["Sec-WebSocket-Version"]
    _invalid_handshake_test(binary, test_timeout, binary_extra_args, headers)


def test_handshake_wrong_version(binary, manual_port, test_timeout, binary_extra_args):
    headers = _valid_headers()
    headers["Sec-WebSocket-Version"] = "8"
    _invalid_handshake_test(binary, test_timeout, binary_extra_args, headers)


def test_handshake_missing_key_header(binary, manual_port, test_timeout, binary_extra_args):
    headers = _valid_headers()
    del headers["Sec-WebSocket-Key"]
    _invalid_handshake_test(binary, test_timeout, binary_extra_args, headers)

def test_echo_token_header(binary, manual_port, test_timeout, binary_extra_args):
    async def handler(ws):
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert "test-token-123" in resp

    asyncio.run(
        run_against_server(
            binary,
            free_port(),
            "/echo",
            handler,
            manual_port,
            test_timeout,
            binary_extra_args,
            additional_headers={"X-Auth-Token": "test-token-123"},
        )
    )


def test_handshake_header_flood(binary, manual_port, test_timeout, binary_extra_args):
    """the server must reject requests with headers > 16 KB"""

    async def run(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            writer.write(b"GET /echo HTTP/1.1\r\nX-Flood: " + b"A" * (17 * 1024) + b"\r\n")
            await writer.drain()

            data = await asyncio.wait_for(reader.read(4096), timeout=5)
            assert not data.startswith(b"HTTP/1.1 101"), "server accepted oversized request"
        finally:
            writer.close()
            await writer.wait_closed()

    asyncio.run(asyncio.wait_for(
        _run_server(binary, free_port(), binary_extra_args, run),
        timeout=test_timeout,
    ))

def test_concurrent_clients(binary, manual_port, test_timeout, binary_extra_args):
    """several clients work at the same time without interfering with each other"""

    async def run(port):
        url = f"ws://127.0.0.1:{port}/echo"

        async def client(idx: int):
            async with websockets.connect(url) as ws:
                for i in range(5):
                    msg = f"client{idx}-msg{i}".encode()
                    await ws.send(msg)
                    resp = await asyncio.wait_for(ws.recv(), timeout=5)
                    assert resp == msg

        await asyncio.gather(*(client(i) for i in range(10)))

    asyncio.run(asyncio.wait_for(
        _run_server(binary, free_port(), binary_extra_args, run),
        timeout=test_timeout,
    ))