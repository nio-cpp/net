import subprocess

from conftest import KeyPair


def run(binary, server, server_keys, client_keys, *extra, timeout=60):
    args = [
        binary,
        "--server-port", str(server.port),
        "--private-key", client_keys.private,
        "--server-public-key", server_keys.public,
        *extra,
    ]
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def test_ping_through_the_tunnel(binary, server, server_keys, client_keys):
    """A handshake with wireguard-go, then ICMP echo through the tunnel: its netstack answers every request"""
    result = run(binary, server, server_keys, client_keys, "--count", "5")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "received 5 of 5" in result.stdout
    assert "state changed to up (1)" in result.stdout
    assert "state changed to up (2)" in result.stdout
    assert "state up" in result.stdout
    assert server.count("Received handshake initiation") == 1


def test_wrong_server_key_gets_no_answer(binary, server, client_keys):
    """The server drops an initiation made for another key: no session, no replies"""
    stranger = KeyPair()
    result = run(binary, server, stranger, client_keys, "--count", "2", "--timeout", "2s")
    assert result.returncode == 1, result.stdout + result.stderr
    assert "received 0 of 2" in result.stdout
    assert "state changed" not in result.stdout
    assert "state down" in result.stdout


def test_rekey_keeps_the_traffic(binary, server, server_keys, client_keys):
    """With rekey_after_time of 1 s the client makes new sessions while it pings for 3 s: no reply is lost.
    rekey_timeout is cut too: one initiation per rekey_timeout at most, 5 s would allow none in the test"""
    result = run(binary, server, server_keys, client_keys, "--count", "30", "--interval", "100ms", "--rekey-after", "1s", "--rekey-timeout", "200ms")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "received 30 of 30" in result.stdout
    assert server.count("Received handshake initiation") >= 2


def test_old_handshake_changes_the_state_by_itself(binary, server, server_keys, client_keys):
    """With reject_after_time of 1.5 s and no traffic after one ping the session gets too old with no event of the
    tunnel: the client wakes for it and the waiter of the state sees network_error"""
    result = run(binary, server, server_keys, client_keys, "--count", "1", "--reject-after", "1500ms", "--linger", "2500ms")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "state changed to up (1)" in result.stdout
    assert "state changed to network_error (1)" in result.stdout
    assert "state changed to network_error (2)" in result.stdout
    assert "state network_error" in result.stdout
