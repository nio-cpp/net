"""A minimal raw WebSocket implementation on top of asyncio streams.

Needed by tests that must control what goes into the socket and when (ping in the middle of
a large write, close without a reply, no reading) -- the `websockets` library does not allow that.
"""
import asyncio
import base64
import hashlib
import os
import socket
import struct

from ws_helpers import free_port, stop_process, wait_listening

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


def accept_value(key: str) -> str:
    return base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()


def build_frame(opcode: int, payload: bytes = b"", mask: bool = False) -> bytes:
    head = bytes([0x80 | opcode])
    n = len(payload)
    m = 0x80 if mask else 0
    if n < 126:
        head += bytes([m | n])
    elif n < 65536:
        head += bytes([m | 126]) + struct.pack(">H", n)
    else:
        head += bytes([m | 127]) + struct.pack(">Q", n)
    if mask:
        key = os.urandom(4)
        payload = bytes(b ^ key[i & 3] for i, b in enumerate(payload)) if n < 4096 else _mask_big(payload, key)
        head += key
    return head + payload


def _mask_big(payload: bytes, key: bytes) -> bytes:
    k = (key * (len(payload) // 4 + 1))[: len(payload)]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(k, "big")).to_bytes(len(payload), "big")


async def read_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    """Reads one frame (fin is required, fragmentation is not supported). Raises
    IncompleteReadError on EOF and AssertionError on an obviously broken header."""
    b0, b1 = await reader.readexactly(2)
    assert b0 & 0x80, f"fragmented/garbage frame header: {b0:#x}"
    assert not (b0 & 0x70), f"reserved bits set: {b0:#x}"
    opcode = b0 & 0x0F
    assert opcode in (0, OP_TEXT, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG), f"bad opcode {opcode:#x} (stream corrupted?)"
    n = b1 & 0x7F
    if n == 126:
        (n,) = struct.unpack(">H", await reader.readexactly(2))
    elif n == 127:
        (n,) = struct.unpack(">Q", await reader.readexactly(8))
    key = await reader.readexactly(4) if b1 & 0x80 else None
    payload = await reader.readexactly(n)
    if key:
        payload = _mask_big(payload, key)
    return opcode, payload


async def read_http_head(reader: asyncio.StreamReader) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            raise ConnectionError("eof during http head")
        data += chunk
    return data


def upgrade_response(key: str) -> bytes:
    return (
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_value(key)}\r\n\r\n"
    ).encode()


async def accept(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, response=upgrade_response) -> None:
    """Server side: accept the upgrade and reply with `response(key)`, a correct 101 by default."""
    head = await read_http_head(reader)
    key = next(
        line.split(b":", 1)[1].strip().decode()
        for line in head.split(b"\r\n")
        if line.lower().startswith(b"sec-websocket-key:")
    )
    writer.write(response(key))
    await writer.drain()


async def read_until_eof(reader: asyncio.StreamReader, timeout: float = 3) -> tuple[list[tuple[int, bytes]], bool]:
    """Frames received before the peer closed the connection, and whether it closed it within `timeout` after the last frame.
    Raises nothing: asyncio silently swallows an exception in a server handler."""
    frames = []
    try:
        while True:
            frames.append(await asyncio.wait_for(read_frame(reader), timeout=timeout))
    except (asyncio.IncompleteReadError, ConnectionError):
        return frames, True
    except TimeoutError:
        return frames, False


def data_frames(frames: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    return [f for f in frames if f[0] in (OP_TEXT, OP_BINARY)]


def abort(writer: asyncio.StreamWriter) -> None:
    """Abort with RST instead of FIN: SO_LINGER with a zero timeout."""
    writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    writer.close()


async def connect(port: int, path: str) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Client side: connect and perform the upgrade."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    key = base64.b64encode(os.urandom(16)).decode()
    writer.write(
        (
            f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
    )
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 101"), head
    return reader, writer


async def run_client_with_raw_server(binary, extra_args, server_cb, timeout, ssl_ctx=None, response=upgrade_response):
    """Starts a raw WS server (optionally TLS), runs the client binary and waits until server_cb has finished.
    `response(key)` is the server reply to the upgrade."""
    port = free_port()
    done = asyncio.Event()

    async def on_conn(reader, writer):
        try:
            await accept(reader, writer, response)
            await server_cb(reader, writer)
        finally:
            done.set()
            writer.close()

    server = await asyncio.start_server(on_conn, "127.0.0.1", port, ssl=ssl_ctx)
    async with server:
        proc = await asyncio.create_subprocess_exec(
            *binary, "--host", "127.0.0.1", "--port", str(port), *extra_args,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await asyncio.wait_for(done.wait(), timeout=timeout)
        finally:
            await stop_process(proc)


# Deliberately larger than the total loopback socket buffers, so that the echo write stalls halfway.
BIG = 24 * 1024 * 1024


def check_client_pong_during_big_echo(binary, extra_args, ssl_ctx=None):
    """An echo client (reads a frame and writes it back) receives 24 MB and gets stuck in a write until the server
    reads. At that moment the server sends a ping: the pong must not end up in the middle of a binary frame."""
    payload = bytes(range(256)) * (BIG // 256)
    seen = []

    async def server(reader, writer):
        writer.write(build_frame(OP_BINARY, payload))
        await writer.drain()
        await asyncio.sleep(0.5)
        writer.write(build_frame(OP_PING, b"ping-1"))
        await writer.drain()
        await asyncio.sleep(0.5)
        while len(seen) < 2:
            seen.append(await asyncio.wait_for(read_frame(reader), timeout=20))

    asyncio.run(asyncio.wait_for(run_client_with_raw_server(binary, extra_args, server, 30, ssl_ctx), timeout=40))
    ops = {op: data for op, data in seen}
    assert ops.get(OP_PONG) == b"ping-1"
    assert ops.get(OP_BINARY) == payload


def check_client_drops_ping_flood(binary, extra_args, ssl_ctx=None):
    """The server does not read (the client is stuck writing the echo) and sends many pings: the client drops the connection as soon as
    the number of unsent pongs exceeds max_queued_pongs (16), instead of accumulating them."""
    payload = bytes(range(256)) * (BIG // 256)
    pings = 1000
    seen = []
    closed = []

    async def server(reader, writer):
        writer.write(build_frame(OP_BINARY, payload))
        await writer.drain()
        await asyncio.sleep(0.5)
        try:
            # the client may drop the connection before all the pings are out
            for i in range(pings):
                writer.write(build_frame(OP_PING, f"ping-{i}".encode()))
            await writer.drain()
            while True:
                seen.append(await asyncio.wait_for(read_frame(reader), timeout=20))
        except (asyncio.IncompleteReadError, ConnectionError):
            closed.append(True)  # possibly in the middle of the echo

    asyncio.run(asyncio.wait_for(run_client_with_raw_server(binary, extra_args, server, 30, ssl_ctx), timeout=40))
    assert closed == [True], "the client kept the connection"
    pongs = [data for op, data in seen if op == OP_PONG]
    assert len(pongs) <= 17, f"{len(pongs)} pongs: the limit is 16 queued plus the one being written"


def check_client_drops_too_large_frame(binary, extra_args, ssl_ctx=None):
    """The header declares 1 TB: the client drops the connection right at the header, without waiting for (or accumulating) data."""
    closed = []

    async def server(reader, writer):
        writer.write(bytes([0x80 | OP_BINARY, 127]) + struct.pack(">Q", 1 << 40) + b"x" * 1024)
        await writer.drain()
        try:
            await asyncio.wait_for(reader.read(), timeout=3)
            closed.append(True)
        except (asyncio.TimeoutError, ConnectionError):
            pass

    asyncio.run(asyncio.wait_for(run_client_with_raw_server(binary, extra_args, server, 10, ssl_ctx), timeout=15))
    assert closed == [True], "the client kept the connection after a frame over max_frame_bytes"


def check_client_replies_to_close(binary, extra_args, ssl_ctx=None):
    """RFC 6455 5.5.1: https://www.rfc-editor.org/rfc/rfc6455#section-5.5.1
    after receiving close, an endpoint must reply with a close frame."""
    reply = []

    async def server(reader, writer):
        writer.write(build_frame(OP_CLOSE, b"\x03\xe8"))
        await writer.drain()
        try:
            reply.append(await asyncio.wait_for(read_frame(reader), timeout=3))
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass

    asyncio.run(asyncio.wait_for(run_client_with_raw_server(binary, extra_args, server, 10, ssl_ctx), timeout=15))
    assert reply == [(OP_CLOSE, b"")], f"no empty close reply, got {reply}"


async def run_raw_client_against_server(binary, path, client_cb, timeout, extra_args=()):
    """Starts the server binary, waits for the port to open, does a raw upgrade and hands (reader, writer) to client_cb."""
    port = free_port()
    proc = await asyncio.create_subprocess_exec(
        *binary, "--port", str(port), *extra_args,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    )

    async def go():
        await wait_listening(port, proc)
        reader, writer = await connect(port, path)
        try:
            await client_cb(reader, writer)
        finally:
            writer.close()

    try:
        await asyncio.wait_for(go(), timeout=timeout)
    finally:
        await stop_process(proc)


def check_server_pong_during_big_echo(binary, extra_args):
    """Mirror of check_client_pong_during_big_echo: the server echoes 24 MB and gets stuck in a write while the client does not read;
    a ping from the client at that moment must not corrupt the frame."""
    payload = bytes(range(256)) * (BIG // 256)
    seen = []

    async def client(reader, writer):
        writer.write(build_frame(OP_BINARY, payload, mask=True))
        await writer.drain()
        await asyncio.sleep(0.5)
        writer.write(build_frame(OP_PING, b"ping-1", mask=True))
        await writer.drain()
        await asyncio.sleep(0.5)
        while len(seen) < 2:
            seen.append(await asyncio.wait_for(read_frame(reader), timeout=20))

    asyncio.run(run_raw_client_against_server(binary, "/echo", client, 40, extra_args))
    ops = {op: data for op, data in seen}
    assert ops.get(OP_PONG) == b"ping-1"
    assert ops.get(OP_BINARY) == payload


def check_server_replies_to_close(binary, extra_args):
    reply = []

    async def client(reader, writer):
        writer.write(build_frame(OP_CLOSE, b"\x03\xe8", mask=True))
        await writer.drain()
        try:
            reply.append(await asyncio.wait_for(read_frame(reader), timeout=3))
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
            pass

    asyncio.run(run_raw_client_against_server(binary, "/echo", client, 15, extra_args))
    assert reply == [(OP_CLOSE, b"")], f"no empty close reply, got {reply}"


def check_client_fails_on(binary, extra_args, data: bytes, response=upgrade_response):
    """The server sends `data`, then an ordinary text frame: the echo client must drop the connection without echoing anything."""
    result = []

    async def server(reader, writer):
        writer.write(data + build_frame(OP_TEXT, b"after"))
        await writer.drain()
        result.append(await read_until_eof(reader))

    asyncio.run(asyncio.wait_for(run_client_with_raw_server(binary, extra_args, server, 10, response=response), timeout=15))
    seen, closed = result[0]
    assert closed and data_frames(seen) == [], f"the client went on with the connection: {seen}"
    return seen


def check_server_fails_on(binary, extra_args, data: bytes):
    """The client sends `data`, then an ordinary text frame: the echo server must drop the connection without echoing anything."""
    result = []

    async def client(reader, writer):
        writer.write(data + build_frame(OP_TEXT, b"after", mask=True))
        await writer.drain()
        result.append(await read_until_eof(reader))

    asyncio.run(run_raw_client_against_server(binary, "/echo", client, 15, extra_args))
    seen, closed = result[0]
    assert closed and data_frames(seen) == [], f"the server went on with the connection: {seen}"
    return seen


def check_server_survives_peer_gone_mid_frame(binary, extra_args, rst: bool):
    """The client vanishes in the middle of a frame (FIN or RST): the server must not hang or crash, the next connection
    is served as usual."""
    port = free_port()

    async def run():
        proc = await asyncio.create_subprocess_exec(
            *binary, "--port", str(port), *extra_args,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await wait_listening(port, proc)
            reader, writer = await connect(port, "/echo")
            writer.write(build_frame(OP_BINARY, bytes(100), mask=True)[:20])
            await writer.drain()
            if rst:
                abort(writer)
            else:
                writer.close()
            await asyncio.sleep(0.2)

            reader, writer = await connect(port, "/echo")
            writer.write(build_frame(OP_TEXT, b"next", mask=True))
            await writer.drain()
            assert await asyncio.wait_for(read_frame(reader), timeout=3) == (OP_TEXT, b"next")
            writer.close()
            assert proc.returncode is None, "the server exited"
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(), timeout=15))


def check_client_closes_on_peer_gone_mid_frame(binary, extra_args):
    """The server sends half a frame and closes its side (FIN): the client must close the connection instead of waiting."""
    closed = []

    async def server(reader, writer):
        writer.write(build_frame(OP_BINARY, bytes(100))[:20])
        await writer.drain()
        writer.write_eof()
        _, eof = await read_until_eof(reader)
        closed.append(eof)

    asyncio.run(asyncio.wait_for(run_client_with_raw_server(binary, extra_args, server, 10), timeout=15))
    assert closed == [True], "the client kept the connection"
