import base64
import os
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def pytest_addoption(parser):
    parser.addoption("--binaries-dir", required=True, help="directory with the functional-* binaries")
    parser.addoption("--server", required=True, help="the wireguard-go peer, tests-blackbox/server")


class KeyPair:
    """An X25519 key pair in base64, as WireGuard writes keys"""

    def __init__(self):
        key = X25519PrivateKey.generate()
        raw = serialization.Encoding.Raw
        self.private = base64.b64encode(key.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())).decode()
        self.public = base64.b64encode(key.public_key().public_bytes(raw, serialization.PublicFormat.Raw)).decode()


class Server:
    """The wireguard-go peer, running until stop(); its verbose log goes to a file the tests can read"""

    def __init__(self, path, server_keys, client_keys, log_path):
        self.log_path = log_path
        self.log = open(log_path, "w")
        self.process = subprocess.Popen(
            [path, "--private-key", server_keys.private, "--peer-public-key", client_keys.public, "--verbose"],
            stdout=subprocess.PIPE,
            stderr=self.log,
            text=True,
        )
        line = self.process.stdout.readline().strip()
        assert line.startswith("ready port="), f"the server did not start: {line!r}"
        self.port = int(line.removeprefix("ready port="))

    def count(self, text):
        """How many lines of the server's log contain `text`"""
        with open(self.log_path) as log:
            return sum(text in line for line in log)

    def stop(self):
        self.process.terminate()
        self.process.wait(timeout=10)
        self.log.close()


@pytest.fixture
def server_keys():
    return KeyPair()


@pytest.fixture
def client_keys():
    return KeyPair()


@pytest.fixture
def server(request, tmp_path, server_keys, client_keys):
    s = Server(request.config.getoption("--server"), server_keys, client_keys, tmp_path / "server.log")
    yield s
    s.stop()


@pytest.fixture
def binary(request):
    test_dir = os.path.basename(os.path.dirname(str(request.fspath)))
    return os.path.join(request.config.getoption("--binaries-dir"), f"functional-{test_dir}")
