import asyncio
import base64
import hashlib

from ws_helpers import free_port, run_client_against, stop_process

IDLE = 0.5
PONG = 0.5
# margin large enough to absorb scheduling jitter around idle+pong
MARGIN = 1.0
# under Wine starting a process takes seconds (wineboot, regsvr32) before idle/pong even begin
WINE_STARTUP_MARGIN = 8.0

# shorter idle/pong do not survive the scheduler jitter of CI/Wine
_TIMEOUT_ARGS = ["--idle", "500ms", "--pong", "500ms"]

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def test_client_keepalive_survives_idle_server(binary, manual_port, test_timeout, binary_extra_args):
    """The server is silent for longer than idle+pong: the client must send a ping itself and
    NOT close the connection, since the server (websockets) answers with pong
    automatically at the protocol level."""

    async def handler(ws):
        await asyncio.sleep(IDLE + PONG + MARGIN)
        await ws.send("still-alive")
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == "still-alive"

    asyncio.run(run_client_against(
        binary, free_port(), handler, manual_port, test_timeout,
        binary_extra_args + _TIMEOUT_ARGS,
    ))


def _accept_value(key: str) -> str:
    digest = hashlib.sha1((key + _WS_GUID).encode()).digest()
    return base64.b64encode(digest).decode()


async def _dead_ws_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """Finishes a valid WS handshake and then stays silent: never reads and
    never writes, imitating a server that stopped responding (including to ping)."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            return
        data += chunk

    key = None
    for line in data.split(b"\r\n"):
        if line.lower().startswith(b"sec-websocket-key:"):
            key = line.split(b":", 1)[1].strip().decode()
            break
    assert key is not None, f"no Sec-WebSocket-Key in request: {data!r}"

    response = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {_accept_value(key)}\r\n"
        "\r\n"
    )
    writer.write(response.encode())
    await writer.drain()

    # Intentionally never read/write again -- client's pings go unanswered.
    await asyncio.sleep(IDLE + PONG + MARGIN + 1)
    # since Python 3.12 Server.wait_closed() waits for every connection
    writer.close()


def test_client_closes_on_unresponsive_server(binary, manual_port, test_timeout, binary_extra_args):
    """The server answers the handshake and then goes completely silent: the client
    must detect this itself by the unanswered ping and finish instead of
    hanging forever."""

    async def run():
        port = free_port()
        server = await asyncio.start_server(_dead_ws_server, "127.0.0.1", port)
        async with server:
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), *binary_extra_args, *_TIMEOUT_ARGS,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=IDLE + PONG + MARGIN + WINE_STARTUP_MARGIN,
                )
            finally:
                await stop_process(proc)

        assert proc.returncode == 0, (
            f"client exited {proc.returncode}\nstdout: {stdout.decode()}\nstderr: {stderr.decode()}"
        )
        closed = [line for line in stdout.splitlines() if line.startswith(b"CLOSED:")]
        assert closed == [b"CLOSED: Read failed: connection_broken"], stdout.decode()

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))


def test_client_reports_the_reason_if_it_failed_before_read(binary, test_timeout, binary_extra_args):
    """A keepalive timeout happens while nobody is waiting in read(): later read() still reports the reason instead of
    a normal close by the peer."""

    async def run():
        port = free_port()
        server = await asyncio.start_server(_dead_ws_server, "127.0.0.1", port)
        async with server:
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), *binary_extra_args, *_TIMEOUT_ARGS,
                "--hold", "2s",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=2 + MARGIN + WINE_STARTUP_MARGIN)
            finally:
                await stop_process(proc)
        closed = [line for line in stdout.splitlines() if line.startswith(b"CLOSED:")]
        assert closed == [b"CLOSED: Read failed: connection_broken"], stdout.decode()

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))


def test_client_write_obeys_the_timeout_of_the_caller(binary, test_timeout, binary_extra_args):
    """The server does not read: both a write stuck on a full socket and a write waiting in the queue behind it end by the timeout
    of the caller, and the connection stays open."""

    async def run():
        port = free_port()
        server = await asyncio.start_server(_dead_ws_server, "127.0.0.1", port)
        async with server:
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), *binary_extra_args,
                "--idle", "30s", "--pong", "30s", "--write-timeout", "500ms",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=3 * 0.5 + MARGIN + WINE_STARTUP_MARGIN)
            finally:
                await stop_process(proc)
        written = [line for line in stdout.splitlines() if line.startswith(b"WRITE:")]
        # the first one only fills the socket and may succeed
        assert len(written) == 3, stdout.decode()
        assert written[1:] == [b"WRITE: Write failed: timeout, closed: false"] * 2, stdout.decode()

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))


async def _endless_headers_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    """Answers the upgrade with status 101 and endless headers with no blank line at the end."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            return
        data += chunk

    writer.write(b"HTTP/1.1 101 Switching Protocols\r\n")
    try:
        while True:
            writer.write(b"X-Padding: " + b"a" * 1000 + b"\r\n")
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()


def test_client_rejects_endless_handshake_response(binary, test_timeout, binary_extra_args):
    """An upgrade response without the end of headers: the client drops the connection at the size limit instead of accumulating it in memory
    until the handshake timeout."""

    async def run():
        port = free_port()
        server = await asyncio.start_server(_endless_headers_server, "127.0.0.1", port)
        async with server:
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), *binary_extra_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=MARGIN + WINE_STARTUP_MARGIN)
            finally:
                await stop_process(proc)
        output = stdout + stderr
        assert b"connection_broken" in output, output.decode(errors="replace")

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))
