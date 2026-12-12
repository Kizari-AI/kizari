"""Signing sidecar: keeps the Ed25519 key out of the agent process.

Run it as a different OS user from the agent, with the key file readable
only by that user:

    kizari keyd --key-file /etc/kizari/agent.key --socket /run/kizari/sign.sock

The agent signs through ``SocketSigner("/run/kizari/sign.sock")``. It can
ask for signatures and the public key, never the private key. The recorder
signs off the agent's critical path, so socket latency does not add to the
agent's own calls.

Wire format: request = 1 byte op (``S`` sign, ``P`` public key) + 4 byte
big-endian length + body; response = 4 byte length + UTF-8 text, or a
length of 0 for an error.
"""

from __future__ import annotations

import os
import socket
import socketserver
import stat
import struct
import threading
from pathlib import Path

from .crypto import LocalSigner, PublicKey

MAX_MESSAGE = 1 << 20


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed")
        buf += chunk
    return buf


def load_key_file(path: str | Path, *, check_mode: bool = True) -> LocalSigner:
    p = Path(path)
    if check_mode and os.name == "posix":
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077:
            raise PermissionError(f"{p} must not be readable by group or others (mode {oct(mode)})")
    seed = p.read_bytes()
    if len(seed) != 32:
        raise ValueError("key file must hold a 32 byte Ed25519 seed")
    return LocalSigner.from_seed(seed)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        signer: LocalSigner = self.server.signer  # type: ignore[attr-defined]
        sock: socket.socket = self.request
        try:
            while True:
                head = sock.recv(5)
                if not head:
                    return
                if len(head) < 5:
                    head += _read_exact(sock, 5 - len(head))
                op, n = head[:1], struct.unpack(">I", head[1:])[0]
                if n > MAX_MESSAGE:
                    sock.sendall(struct.pack(">I", 0))
                    return
                body = _read_exact(sock, n)
                if op == b"S":
                    out = signer.sign(body).encode()
                elif op == b"P":
                    out = signer.public_key.to_text().encode()
                else:
                    out = b""
                sock.sendall(struct.pack(">I", len(out)) + out)
        except (ConnectionError, OSError):
            return


# Unix sockets only. On Windows the module must still import, because `kizari bundle --sign-key`
# uses load_key_file from here; only the sidecar itself is unavailable there.
_UnixServer = getattr(socketserver, "UnixStreamServer", None)


class KeyServer(socketserver.ThreadingMixIn, _UnixServer or socketserver.TCPServer):  # type: ignore[misc]
    daemon_threads = True

    def __init__(self, socket_path: str, signer: LocalSigner):
        if _UnixServer is None:
            raise OSError("kizari keyd needs Unix domain sockets, which this platform does not provide")
        if os.path.exists(socket_path):
            os.unlink(socket_path)
        self.signer = signer
        super().__init__(socket_path, _Handler)
        os.chmod(socket_path, 0o660)


def serve(key_file: str, socket_path: str, *, check_mode: bool = True) -> None:
    KeyServer(socket_path, load_key_file(key_file, check_mode=check_mode)).serve_forever()


class SocketSigner:
    """Signer that asks the keyd sidecar to sign. Holds no key material."""

    def __init__(self, socket_path: str, timeout: float = 5.0):
        self.socket_path = socket_path
        self.timeout = timeout
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self.public_key = PublicKey.from_text(self._call(b"P", b""))

    def _connect(self) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.socket_path)
        return s

    def _call(self, op: bytes, body: bytes) -> str:
        with self._lock:
            for attempt in (0, 1):
                try:
                    if self._sock is None:
                        self._sock = self._connect()
                    self._sock.sendall(op + struct.pack(">I", len(body)) + body)
                    n = struct.unpack(">I", _read_exact(self._sock, 4))[0]
                    if n == 0:
                        raise RuntimeError("keyd refused the request")
                    return _read_exact(self._sock, n).decode()
                except (ConnectionError, OSError):
                    if self._sock is not None:
                        self._sock.close()
                    self._sock = None
                    if attempt:
                        raise
        raise RuntimeError("unreachable")

    @property
    def key_id(self) -> str:
        return self.public_key.key_id

    def sign(self, message: bytes) -> str:
        return self._call(b"S", message)
