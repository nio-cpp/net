import asyncio

import websockets

import raw_ws
from ws_helpers import free_port, stop_process, wait_listening


def test_gate_waits_for_connection_tasks(binary, test_timeout, binary_extra_args):
    port = free_port()

    async def run():
        proc = await asyncio.create_subprocess_exec(
            *binary, "--host", "127.0.0.1", "--port", str(port), "--log-level", "info", *binary_extra_args,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await wait_listening(port, proc)
            async with websockets.connect(f"ws://127.0.0.1:{port}/gate") as ws:
                await ws.send("bye")
                await asyncio.wait_for(ws.wait_closed(), timeout=5)
            # the server stops itself once the gate is closed, i.e. all tasks of the connection have finished
            assert await asyncio.wait_for(proc.wait(), timeout=5) == 0
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))


def test_gate_is_released_when_the_peer_never_answers_close(binary, test_timeout, binary_extra_args):
    """The peer does not answer our close: the connection loops end by the `pong` timeout and release the gate."""
    port = free_port()

    async def run():
        proc = await asyncio.create_subprocess_exec(
            *binary, "--host", "127.0.0.1", "--port", str(port), "--pong", "300ms", *binary_extra_args,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await wait_listening(port, proc)
            reader, writer = await raw_ws.connect(port, "/gate")
            writer.write(raw_ws.build_frame(raw_ws.OP_TEXT, b"bye", mask=True))
            await writer.drain()
            # no CLOSE in reply: the peer stays silent
            assert (await asyncio.wait_for(raw_ws.read_frame(reader), timeout=5))[0] == raw_ws.OP_CLOSE
            assert await asyncio.wait_for(proc.wait(), timeout=5) == 0
            writer.close()
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))


def test_close_under_ended_scope_does_not_wait_for_the_peer(binary, test_timeout, binary_extra_args):
    """The peer is silent and the scope of the `close()` caller has ended: the connection is dropped at once without waiting for `pong`."""
    port = free_port()

    async def run():
        proc = await asyncio.create_subprocess_exec(
            *binary, "--host", "127.0.0.1", "--port", str(port), "--pong", "60s", *binary_extra_args,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            await wait_listening(port, proc)
            reader, writer = await raw_ws.connect(port, "/cancelled_close")
            writer.write(raw_ws.build_frame(raw_ws.OP_TEXT, b"bye", mask=True))
            await writer.drain()
            assert (await asyncio.wait_for(raw_ws.read_frame(reader), timeout=5))[0] == raw_ws.OP_CLOSE
            assert await asyncio.wait_for(proc.wait(), timeout=5) == 0
            writer.close()
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(), timeout=test_timeout))
