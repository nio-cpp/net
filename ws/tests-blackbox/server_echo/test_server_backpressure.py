import asyncio

import websockets

from ws_helpers import RSS_LIMIT_MB, free_port, require_rss, rss_mb, stop_process, wait_listening

FRAME = 256 * 1024
COUNT = 96  # 24 MB: well above max_pending_bytes (1 MB) and the socket buffers



def test_server_backpressure_pauses_and_resumes(binary, binary_extra_args, test_timeout, request):
    """The client sends frames to the echo server without reading the replies: the server gets stuck writing the echo, stops taking frames
    through read() and must pause reading instead of accumulating them in memory. When the client starts reading,
    the server must continue and return all frames whole and in order."""
    require_rss(request)

    async def run():
        port = free_port()
        proc = await asyncio.create_subprocess_exec(
            *binary, "--port", str(port), "--log-level", "info", *binary_extra_args,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await wait_listening(port, proc)
            # max_queue=1: the client library stops reading the socket as well, so the echoes pile up in the server
            async with websockets.connect(f"ws://127.0.0.1:{port}/echo", compression=None, max_size=None, max_queue=1) as ws:
                async def send_all():
                    for i in range(COUNT):
                        await ws.send(bytes([i % 256]) * FRAME)

                sender = asyncio.create_task(send_all())
                await asyncio.sleep(2)
                assert not sender.done(), "the server took all frames without anyone reading the echoes"
                rss = rss_mb(proc.pid)

                for i in range(COUNT):
                    echo = await asyncio.wait_for(ws.recv(), timeout=10)
                    assert echo == bytes([i % 256]) * FRAME, f"echo {i} is corrupted"
                await sender
                return rss
        finally:
            await stop_process(proc)

    rss = asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))
    assert rss < RSS_LIMIT_MB, f"server RSS {rss:.0f} MB while the client did not read the echoes"
