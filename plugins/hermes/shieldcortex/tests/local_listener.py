"""A small HTTP listener on this machine for the client tests. It records what it was asked."""
import contextlib
import json
import os
import socket
import threading
import time
from pathlib import Path
from unittest import mock

PLUGIN_DIR = Path(__file__).resolve().parents[1]
ALLOW = {"decision": "allow", "signals": [], "reason": ""}
QUESTION = "/api/auth/session-token"
JUDGE = "/api/v1/action-guard"


class Asked:
    """One request as it was received."""

    def __init__(self, head: bytes, body: bytes):
        lines = head.decode("latin-1").split("\r\n")
        self.method, self.target, _ = lines[0].split(" ", 2)
        self.headers = {k.strip().lower(): v.strip() for k, _, v in (line.partition(":") for line in lines[1:])}
        self.body = body

    @property
    def token(self):
        value = self.headers.get("authorization")
        return None if value is None else value.replace("Bearer ", "", 1)

    @property
    def row(self):
        return self.method, self.target, self.token


def answer(status: int, body=b"", *headers: str, words: str = "Some Words") -> bytes:
    data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
    lines = [f"HTTP/1.1 {status} {words}", f"Content-Length: {len(data)}", "Connection: close", *headers]
    return "\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + data


class Listener:
    """`reply(asked)` gives the bytes to send, or writes them itself with `reply(asked, connection)`."""

    def __init__(self, reply=None, *, host="127.0.0.1", port=0, family=socket.AF_INET, raw=None):
        self.asked, self.connections, self.closed_by_peer = [], 0, threading.Semaphore(0)
        self._reply, self._raw, self._threads, self._stop = reply, raw, [], threading.Event()
        self._socket = socket.socket(family, socket.SOCK_STREAM)
        self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if raw is not None:
            self._socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self._socket.bind((host, port))
        self._socket.listen(16)
        self._socket.settimeout(0.05)
        self.port = self._socket.getsockname()[1]
        self._start(self._accept)

    def _start(self, target, *args):
        thread = threading.Thread(target=target, args=args, name="listener", daemon=True)
        self._threads.append(thread)
        thread.start()

    def _accept(self):
        while not self._stop.is_set():
            try:
                connection, _ = self._socket.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self.connections += 1
            self._start(self._serve, connection)

    def _serve(self, connection):
        with connection, contextlib.suppress(OSError):
            connection.settimeout(10)
            if self._raw is not None:
                self._raw(connection, self._stop)
                return
            data = b""
            while b"\r\n\r\n" not in data:
                more = connection.recv(65536)
                if not more:
                    return
                data += more
            head, _, body = data.partition(b"\r\n\r\n")
            asked = Asked(head, body)
            while len(asked.body) < int(asked.headers.get("content-length") or 0):
                asked.body += receive(connection)
            self.asked.append(asked)
            sent = self._reply(asked)
            try:
                if callable(sent):
                    sent(connection)
                else:
                    connection.sendall(sent)
                connection.shutdown(socket.SHUT_WR)
                while connection.recv(65536):
                    pass
            except socket.timeout:
                return  # still open
            except OSError:
                pass  # closed with something unread; which error that gives depends on the system
            self.closed_by_peer.release()

    @property
    def rows(self):
        return [asked.row for asked in self.asked]

    def url(self, host="127.0.0.1", scheme="http"):
        return f"{scheme}://{host}:{self.port}"

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._stop.set()
        self._socket.close()
        for thread in self._threads:
            thread.join(10)


def receive(connection) -> bytes:
    """The next bytes of a request that isn't complete yet; an early end is an error."""
    data = connection.recv(65536)
    if not data:
        raise ConnectionResetError("closed in the middle of a request")
    return data


def drip(data: bytes, *, pause=0.1, at_once=0):
    """Sends `data` one byte at a time, after the first `at_once` bytes in one piece."""

    def send(connection):
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connection.sendall(data[:at_once])
        for i in range(at_once, len(data)):
            connection.sendall(data[i:i + 1])
            time.sleep(pause)

    return send


def token_server(current: str, verdict=None, question=None):
    """Judges only with the token `current`, and tells it when it is asked."""

    def reply(asked):
        if asked.target == QUESTION:
            return answer(200, {"token": current}) if question is None else question
        if asked.token != current:
            return answer(401, {"error": "Invalid token", "code": "AUTH_INVALID"})
        return answer(200, ALLOW if verdict is None else verdict)

    return reply


@contextlib.contextmanager
def settings(**values):
    """The environment without any proxy or ShieldCortex setting, plus `values`."""
    kept = {
        k: v for k, v in os.environ.items()
        if not k.lower().endswith("_proxy") and not k.startswith(("SHIELDCORTEX_", "HERMES_")) and k != "REQUEST_METHOD"
    }
    with mock.patch.dict(os.environ, {**kept, **values}, clear=True):
        yield
