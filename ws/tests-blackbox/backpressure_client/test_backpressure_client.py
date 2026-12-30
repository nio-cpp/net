import asyncio

import websockets

import raw_ws

from ws_helpers import RSS_LIMIT_MB, free_port, require_rss, rss_mb, stop_process

FRAME = 1024 * 1024
# The client does not read: once the socket buffers are full, the server has to hit the TCP window
COUNT = 256



def test_client_does_not_buffer_unread_frames_unboundedly(binary, binary_extra_args, request):
    require_rss(request)

    async def run():
        port = free_port()
        sent = 0
        frame = bytes(FRAME)

        async def handler(ws):
            nonlocal sent
            try:
                for _ in range(COUNT):
                    await ws.send(frame)
                    sent += 1
            except websockets.ConnectionClosed:
                pass
            await asyncio.sleep(10)

        async with websockets.serve(handler, "127.0.0.1", port, compression=None, max_size=None):
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), "--hold", "4s", *binary_extra_args,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                await asyncio.sleep(2.5)
                return rss_mb(proc.pid), sent
            finally:
                await stop_process(proc)

    rss, sent = asyncio.run(asyncio.wait_for(run(), timeout=20))
    assert rss < RSS_LIMIT_MB, f"client RSS {rss:.0f} MB after server pushed {sent} MB to a client that never reads"


def markers(stdout: str) -> list[str]:
    """Marker lines of the binary: CONNECTED, DONE, READ n, CORRUPTED i."""
    return [line for line in stdout.splitlines() if line.split(" ", 1)[0] in ("CONNECTED", "DONE", "READ", "CORRUPTED")]


def test_client_resumes_reading_after_backpressure(binary, binary_extra_args, test_timeout):
    """The client does not read until more than max_pending_bytes has accumulated (reading is paused), then reads everything:
    the frames must arrive whole and in order."""
    count = 24
    size = 256 * 1024  # 6 MB: more than max_pending_bytes (1 MB) plus the socket buffers

    async def run():
        port = free_port()

        async def handler(ws):
            for i in range(count):
                await ws.send(bytes([i % 256]) * size)
            await ws.wait_closed()  # the client closes it once it has read everything

        async with websockets.serve(handler, "127.0.0.1", port, compression=None, max_size=None):
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), "--hold", "1s", "--read", str(count), *binary_extra_args,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                stdout, _ = await proc.communicate()
                return stdout.decode(errors="replace")
            finally:
                await stop_process(proc)

    stdout = asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))
    assert markers(stdout) == ["CONNECTED", "DONE", f"READ {count}"], stdout[-2000:]


def test_client_reads_frames_received_before_close(binary, binary_extra_args, test_timeout):
    """The server sends frames and closes the connection right away, before the client has read them: frames that arrived before close
    must still be delivered by read()."""
    count = 8

    async def run():
        port = free_port()

        async def handler(ws):
            for i in range(count):
                await ws.send(bytes([i % 256]) * 1024)
            await ws.close()

        async with websockets.serve(handler, "127.0.0.1", port, compression=None):
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), "--hold", "1s", "--read", str(count), *binary_extra_args,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                stdout, _ = await proc.communicate()
                return stdout.decode(errors="replace")
            finally:
                await stop_process(proc)

    stdout = asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))
    assert markers(stdout) == ["CONNECTED", "DONE", f"READ {count}"], stdout[-2000:]


def test_client_counts_empty_frames_against_the_limit(binary, binary_extra_args, test_timeout, request):
    """An empty frame also takes memory: a stream of empty frames to a client that does not read must hit
    max_pending_bytes instead of piling up without limit."""
    require_rss(request)
    flood = bytes([0x80 | raw_ws.OP_BINARY, 0]) * 4_000_000  # 8 MB on the wire, ~130 MB queued if empty frames were free

    async def run():
        port = free_port()

        async def on_conn(reader, writer):
            await raw_ws.accept(reader, writer)
            writer.write(flood)
            try:
                await writer.drain()
                await reader.read()
            except ConnectionError:
                pass
            writer.close()

        server = await asyncio.start_server(on_conn, "127.0.0.1", port)
        async with server:
            proc = await asyncio.create_subprocess_exec(
                *binary, "--host", "127.0.0.1", "--port", str(port), "--hold", "4s", *binary_extra_args,
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                await asyncio.sleep(2.5)
                return rss_mb(proc.pid)
            finally:
                await stop_process(proc)

    rss = asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))
    assert rss < RSS_LIMIT_MB, f"client RSS {rss:.0f} MB after a flood of empty frames it never read"
