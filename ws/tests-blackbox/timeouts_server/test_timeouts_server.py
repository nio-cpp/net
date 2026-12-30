import asyncio
import base64

import pytest

import raw_ws

from ws_helpers import drain, free_port, log_binary_output, run_against_server, stop_process, wait_listening

IDLE = 0.5
PONG = 0.5
# margin large enough to absorb scheduling jitter around idle+pong
MARGIN = 1.0

# shorter idle/pong do not survive the scheduler jitter of CI/Wine
_TIMEOUT_ARGS = ["--idle", "500ms", "--pong", "500ms"]


async def _read_until_closed(reader: asyncio.StreamReader, overall_timeout: float):
    """Reads and discards any bytes (for example, a ping frame from the server while
    it is still waiting for pong) until the connection is closed (EOF)."""
    loop = asyncio.get_event_loop()
    deadline = loop.time() + overall_timeout
    while True:
        remaining = deadline - loop.time()
        assert remaining > 0, "server did not close the unresponsive connection"
        chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
        if chunk == b"":
            return


def test_idle_connection_survives_via_keepalive_ping(binary, manual_port, test_timeout, binary_extra_args, pytestconfig):
    """The client sends nothing for longer than idle+pong: the server must ping
    it itself and NOT close the connection, since the client replies (the websockets
    library does this automatically at the protocol level)."""

    if pytestconfig.getoption("--emulator"):
        # TODO
        # in the win backend the timer of the last successful read sometimes fires while waiting for pong
        pytest.skip("flaky on Windows CI under Wine")

    async def handler(ws):
        await asyncio.sleep(IDLE + PONG + MARGIN)
        await ws.send("still-alive")
        resp = await asyncio.wait_for(ws.recv(), timeout=5)
        assert resp == "still-alive"

    asyncio.run(run_against_server(
        binary, free_port(), "/ws", handler, manual_port, test_timeout,
        binary_extra_args + _TIMEOUT_ARGS,
    ))


def test_dead_peer_closed_after_idle_and_pong_timeout(binary, manual_port, test_timeout, binary_extra_args):
    """A peer that neither reads nor writes after the handshake (does not answer ping)
    must be disconnected by the server after about idle+pong."""

    async def run():
        port = free_port()
        proc = await asyncio.create_subprocess_exec(
            *binary, "--port", str(port), *binary_extra_args, *_TIMEOUT_ARGS,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        # without draining, the stdout/stderr pipe fills up and the server blocks writing to the log
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        drain_out = asyncio.create_task(drain(proc.stdout, stdout_chunks))
        drain_err = asyncio.create_task(drain(proc.stderr, stderr_chunks))
        try:
            await wait_listening(port, proc)

            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            key = base64.b64encode(b"0123456789abcdef").decode()
            request = (
                "GET /ws HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "\r\n"
            )
            writer.write(request.encode())
            await writer.drain()

            response = await asyncio.wait_for(reader.read(4096), timeout=5)
            assert response.startswith(b"HTTP/1.1 101"), f"handshake failed: {response!r}"

            await _read_until_closed(reader, IDLE + PONG + MARGIN)

            writer.close()
            await writer.wait_closed()
        finally:
            await stop_process(proc)
            await asyncio.gather(drain_out, drain_err)
            log_binary_output(stdout_chunks, stderr_chunks)

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))


def test_keepalive_goes_on_with_infinite_pong(binary, binary_extra_args):
    """An endless `pong`: after answering a ping the server keeps pinging every `idle` instead of going quiet."""
    pings = []

    async def client(reader, writer):
        loop = asyncio.get_running_loop()
        end = loop.time() + 1.5
        while loop.time() < end:
            try:
                op, data = await asyncio.wait_for(raw_ws.read_frame(reader), timeout=end - loop.time())
            except TimeoutError:
                break
            if op == raw_ws.OP_PING:
                pings.append(data)
                writer.write(raw_ws.build_frame(raw_ws.OP_PONG, data, mask=True))
                await writer.drain()

    asyncio.run(raw_ws.run_raw_client_against_server(binary, "/ws", client, 10, [*binary_extra_args, "--idle", "150ms", "--infinite-pong"]))
    assert len(pings) >= 3, f"{len(pings)} pings in 1.5 s with idle 150 ms"


HANDSHAKE = 0.5
# the upgrade request trickles in by a header line every TRICKLE, so every read of the server gets something
TRICKLE = 0.1


async def _trickle_until_closed(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, overall_timeout: float) -> float:
    """Sends an upgrade request one header line per TRICKLE and does not finish it until the server closes the connection.
    Returns how many seconds it lasted."""
    loop = asyncio.get_running_loop()
    start = loop.time()
    writer.write(b"GET /ws HTTP/1.1\r\n")
    i = 0
    while True:
        assert loop.time() - start < overall_timeout, "server did not close the slow upgrade"
        try:
            if await asyncio.wait_for(reader.read(4096), timeout=TRICKLE) == b"":
                return loop.time() - start
        except TimeoutError:
            pass
        except ConnectionResetError:
            return loop.time() - start
        try:
            writer.write(f"X-Slow-{i}: 1\r\n".encode())
            await writer.drain()
        except ConnectionResetError:
            return loop.time() - start
        i += 1


async def _run_slow_upgrade(binary: list[str], args: list[str], overall_timeout: float) -> tuple[float, list[bytes]]:
    """Starts timeouts_server and slowly sends it an upgrade until it closes the connection. Returns the time until
    closing and the `ACCEPT:` lines of that connection (in --accept mode)."""
    port = free_port()
    proc = await asyncio.create_subprocess_exec(
        *binary, "--port", str(port), *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    drain_out = asyncio.create_task(drain(proc.stdout, stdout_chunks))
    drain_err = asyncio.create_task(drain(proc.stderr, stderr_chunks))

    def accepted() -> list[bytes]:
        # the first one is the probe of wait_listening: the server takes connections one by one
        return [line for line in b"".join(stdout_chunks).splitlines() if line.startswith(b"ACCEPT:")][1:]

    try:
        await wait_listening(port, proc)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        elapsed = await _trickle_until_closed(reader, writer, overall_timeout)
        writer.close()
        # in --accept mode the result is printed right after the connection is dropped
        loop = asyncio.get_running_loop()
        end = loop.time() + 2
        while "--accept" in args and not accepted() and loop.time() < end:
            await asyncio.sleep(0.05)
        return elapsed, accepted()
    finally:
        await stop_process(proc)
        await asyncio.gather(drain_out, drain_err)
        log_binary_output(stdout_chunks, stderr_chunks)


def test_router_closes_a_slow_upgrade_after_handshake(binary, test_timeout, binary_extra_args):
    """The client sends an upgrade request line by line and does not finish it: the router closes the connection `handshake` after
    the start, even though every server read receives something."""
    elapsed, _ = asyncio.run(asyncio.wait_for(
        _run_slow_upgrade(binary, [*binary_extra_args, "--handshake", "500ms"], HANDSHAKE + MARGIN),
        timeout=test_timeout))
    assert elapsed >= HANDSHAKE - TRICKLE, f"closed after {elapsed:.2f} s, handshake is {HANDSHAKE} s"


def test_accept_fails_the_connection_after_handshake(binary, test_timeout, binary_extra_args):
    """The `handshake` from the settings has expired: accept() returns connection_broken, not timeout, which is left to the
    caller's cancel_scope."""
    elapsed, accepted = asyncio.run(asyncio.wait_for(
        _run_slow_upgrade(binary, [*binary_extra_args, "--accept", "--handshake", "500ms"], HANDSHAKE + MARGIN),
        timeout=test_timeout))
    assert elapsed >= HANDSHAKE - TRICKLE, f"closed after {elapsed:.2f} s, handshake is {HANDSHAKE} s"
    assert accepted == [b"ACCEPT: connection_broken"], accepted


def test_accept_obeys_the_timeout_of_the_caller(binary, test_timeout, binary_extra_args):
    """The caller's cancel_scope is shorter than `handshake`: accept() returns timeout."""
    elapsed, accepted = asyncio.run(asyncio.wait_for(
        _run_slow_upgrade(binary, [*binary_extra_args, "--accept", "--handshake", "10s", "--accept-timeout", "500ms"],
                          HANDSHAKE + MARGIN),
        timeout=test_timeout))
    assert elapsed >= HANDSHAKE - TRICKLE, f"closed after {elapsed:.2f} s, the timeout of the caller is {HANDSHAKE} s"
    assert accepted == [b"ACCEPT: timeout"], accepted
