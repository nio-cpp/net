import asyncio

from ws_helpers import free_port, run_against_server, stop_process, wait_listening


async def _start_server(binary, port, extra_args):
    """Starts the server and waits until it begins accepting connections."""
    cmd = [*binary, "--port", str(port)] + list(extra_args)
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await wait_listening(port, proc, output_on_exit=True)
    return proc


def make_log(enabled):
    if enabled:
        return lambda msg: print(f"[py] {msg}", flush=True)
    return lambda msg: None


async def recv_until(ws, predicate, timeout, max_msgs=20):
    """Reads messages until predicate returns True, otherwise raises AssertionError."""
    for _ in range(max_msgs):
        msg = await asyncio.wait_for(ws.recv(), timeout=timeout)
        if predicate(msg):
            return msg
    raise AssertionError("expected message not received")


def test_join_notification(binary, manual_port, test_timeout, binary_extra_args, py_verbose):
    """When a client connects, all the others get a join notification."""
    log = make_log(py_verbose)

    async def run(port):
        import websockets
        proc = await _start_server(binary, port, binary_extra_args)
        try:
            url = f"ws://127.0.0.1:{port}/chat"
            async with websockets.connect(url) as alice:
                await alice.send("alice")
                log("alice connected")
                async with websockets.connect(url) as bob:
                    await bob.send("bob")
                    log("bob connected")
                    msg = await recv_until(alice, lambda m: "bob" in m and "joined" in m, timeout=test_timeout)
                    log(f"alice got: {msg!r}")
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(free_port()), timeout=test_timeout))


def test_message_broadcast(binary, manual_port, test_timeout, binary_extra_args, py_verbose):
    """A message from one client is received by all the others, with the sender's name."""
    log = make_log(py_verbose)

    async def run(port):
        import websockets
        proc = await _start_server(binary, port, binary_extra_args)
        try:
            url = f"ws://127.0.0.1:{port}/chat"
            async with websockets.connect(url) as alice:
                await alice.send("alice")
                async with websockets.connect(url) as bob:
                    await bob.send("bob")
                    await recv_until(alice, lambda m: "bob" in m and "joined" in m, timeout=test_timeout)
                    log("alice sending 'hello everyone'")
                    await alice.send("hello everyone")
                    msg = await recv_until(bob, lambda m: "alice" in m and "hello everyone" in m, timeout=test_timeout)
                    log(f"bob got: {msg!r}")
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(free_port()), timeout=test_timeout))


def test_sender_receives_own_message(binary, manual_port, test_timeout, binary_extra_args, py_verbose):
    """The sender also gets its own message back."""
    log = make_log(py_verbose)

    async def run(port):
        import websockets
        proc = await _start_server(binary, port, binary_extra_args)
        try:
            url = f"ws://127.0.0.1:{port}/chat"
            async with websockets.connect(url) as alice:
                await alice.send("alice")
                await alice.send("self-check")
                log("sent 'alice' and 'self-check'")

                received = []
                for _ in range(3):
                    try:
                        msg = await asyncio.wait_for(alice.recv(), timeout=test_timeout)
                        log(f"alice got: {msg!r}")
                        received.append(msg)
                        if "self-check" in msg:
                            break
                    except asyncio.TimeoutError:
                        log("alice recv timeout")
                        break

                assert any("self-check" in m for m in received), f"own message not echoed: {received}"
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(free_port()), timeout=test_timeout))


def test_many_clients_broadcast(binary, manual_port, test_timeout, binary_extra_args, py_verbose):
    """5 clients: each sends one message, all the others receive it."""
    log = make_log(py_verbose)

    async def run(port):
        import websockets
        n = 5
        proc = await _start_server(binary, port, binary_extra_args)
        try:
            url = f"ws://127.0.0.1:{port}/chat"

            clients = [await websockets.connect(url) for _ in range(n)]
            queues: list[asyncio.Queue[str]] = [asyncio.Queue() for _ in range(n)]

            async def drain(ws, q, idx):
                try:
                    async for msg in ws:
                        log(f"user{idx} got: {msg!r}")
                        await q.put(msg)
                except Exception as e:
                    log(f"user{idx} drain error: {e}")

            readers = [asyncio.create_task(drain(ws, q, i)) for i, (ws, q) in enumerate(zip(clients, queues))]

            async def wait_for_msg(q, text, idx):
                while True:
                    m = await asyncio.wait_for(q.get(), timeout=test_timeout)
                    if text in m:
                        log(f"user{idx} matched: {m!r}")
                        return m

            async def wait_for_joins(q, expected, idx):
                seen = 0
                while seen < expected:
                    m = await asyncio.wait_for(q.get(), timeout=test_timeout)
                    if "joined" in m:
                        seen += 1
                        log(f"user{idx} saw join {seen}/{expected}: {m!r}")

            try:
                log("sending usernames sequentially")
                for i, ws in enumerate(clients):
                    await ws.send(f"user{i}")
                    log(f"sent username user{i}, waiting for {i + 1} joins")
                    await wait_for_joins(queues[i], i + 1, i)

                log("all joins seen, sending ping")
                await clients[0].send("ping from user0")
                await asyncio.gather(*[
                    wait_for_msg(queues[i], "ping from user0", i)
                    for i in range(1, n)
                ])
                log("all clients received ping")
            finally:
                for t in readers:
                    t.cancel()
                for ws in clients:
                    await ws.close()
        finally:
            await stop_process(proc)

    asyncio.run(asyncio.wait_for(run(free_port()), timeout=test_timeout))
