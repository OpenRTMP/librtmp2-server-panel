"""Gunicorn worker that only hands complete requests to its threads.

The stock ``gthread`` worker reads each request inside one of its few threads.
A client that sends half a request, or nothing at all, occupies that thread, so
a handful of such connections stop the panel for everybody. This worker reads
the request in its event loop first. Unfinished ones cost no thread, are closed
after ``REQUEST_TIMEOUT`` seconds, and the oldest gives way when there are too
many. The panel can therefore be reached without a reverse proxy in front.

Use it with ``gunicorn --worker-class panel_worker.PanelWorker``.
"""

import contextlib
import selectors
import socket
import struct
import time
from collections import OrderedDict
from functools import partial

from gunicorn import util
from gunicorn.workers.gthread import TConn, ThreadWorker

# Seconds a client has to send its complete request.
REQUEST_TIMEOUT = 15.0
# Seconds a response may make no progress before its connection is dropped.
SEND_TIMEOUT = 10
# Connections without a complete request that are kept at the same time.
MAX_WAITING = 256
# The panel only receives small forms.
MAX_HEAD_BYTES = 64 * 1024
MAX_BODY_BYTES = 64 * 1024
# Large enough for the panel's biggest page or static file, so that a thread
# does not wait for a slow reader.
SEND_BUFFER_BYTES = 1024 * 1024

_HEAD_END = b"\r\n\r\n"

INCOMPLETE = "incomplete"
COMPLETE = "complete"
LENGTH_REQUIRED = "411 Length Required"
BODY_TOO_LARGE = "413 Content Too Large"
HEAD_TOO_LARGE = "431 Request Header Fields Too Large"


def _body_length(head):
    """Return the declared body length and, if there is one, the final state.

    The state is set when the headers alone already decide about the request.
    """
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        name = name.lower()
        if name == b"transfer-encoding":
            return 0, LENGTH_REQUIRED
        if name == b"content-length":
            value = value.strip()
            if not value.isdigit():
                return 0, COMPLETE
            value = value.lstrip(b"0") or b"0"
            if len(value) > 9 or int(value) > MAX_BODY_BYTES:
                return 0, BODY_TOO_LARGE
            length = max(length, int(value))
    return length, None


def request_state(data):
    """Tell whether ``data`` holds a complete request, or why it is refused.

    A request with a malformed header counts as complete: Gunicorn's own
    parser rejects it without reading any further.
    """
    head_end = data.find(_HEAD_END)
    if head_end > MAX_HEAD_BYTES or (head_end < 0 and len(data) > MAX_HEAD_BYTES):
        return HEAD_TOO_LARGE
    if head_end < 0:
        return INCOMPLETE
    length, state = _body_length(bytes(data[:head_end]))
    if state is not None:
        return state
    if len(data) < head_end + len(_HEAD_END) + length:
        return INCOMPLETE
    return COMPLETE


def expects_continue(data):
    """Tell whether the client waits for ``100 Continue`` to send the body."""
    head, end, _ = bytes(data).partition(_HEAD_END)
    request_line, *headers = head.split(b"\r\n")
    if not end or not request_line.endswith(b"HTTP/1.1"):
        return False
    fields = (line.partition(b":") for line in headers)
    return any(
        name.lower() == b"expect" and value.strip().lower() == b"100-continue"
        for name, _, value in fields
    )


class PanelConn(TConn):
    """Connection whose next request is collected before a thread sees it."""

    def __init__(self, cfg, sock, client, server):
        super().__init__(cfg, sock, client, server)
        self.received = bytearray()
        self.deadline = 0.0
        self.continued = False

    def close(self, graceful=False):
        # Gunicorn lingers for up to two seconds here, on the event loop. The
        # request has been read completely, so nothing is left to wait for.
        if graceful:
            with contextlib.suppress(OSError):
                self.sock.shutdown(socket.SHUT_WR)
                self.sock.setblocking(False)
                self.sock.recv(MAX_BODY_BYTES)
        util.close(self.sock)


class PanelWorker(ThreadWorker):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Connections with an unfinished request, oldest first.
        self.waiting = OrderedDict()
        # sendfile() ignores the send timeout of the socket.
        self.cfg.set("sendfile", False)
        # TLS, HTTP/2 and the PROXY protocol put other bytes in front of the
        # request; Gunicorn has to read those itself.
        self.collects_requests = not (
            self.cfg.is_ssl
            or self.cfg.proxy_protocol not in (False, None, "off")
            or "h2" in (self.cfg.http_protocols or "")
        )

    def accept(self, listener):
        if not self.collects_requests:
            super().accept(listener)
            return
        try:
            client_sock, client_addr = listener.accept()
        except (BlockingIOError, ConnectionAbortedError):
            return
        self.nr_conns += 1
        with contextlib.suppress(OSError):
            client_sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack("ll", SEND_TIMEOUT, 0)
            )
            client_sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_SNDBUF, SEND_BUFFER_BYTES
            )
        self.enqueue_req(
            PanelConn(self.cfg, client_sock, client_addr, listener.getsockname())
        )

    def enqueue_req(self, conn):
        """Collect the next request of ``conn``; runs on the event loop."""
        if not isinstance(conn, PanelConn):
            super().enqueue_req(conn)
            return
        if conn.parser is not None:
            # The start of a request the client sent right after the last one.
            conn.received += conn.parser.unreader.take_buffered()
        conn.sock.setblocking(False)
        conn.deadline = time.monotonic() + REQUEST_TIMEOUT
        conn.continued = False
        if len(self.waiting) >= MAX_WAITING:
            self._drop(next(iter(self.waiting)))
        self.waiting[conn] = None
        self.poller.register(
            conn.sock, selectors.EVENT_READ, partial(self._receive, conn)
        )
        self._receive(conn, conn.sock)

    def _receive(self, conn, client):
        if conn not in self.waiting:
            # Dropped by an event of the same round to make room for another.
            return
        state = request_state(conn.received)
        while state is INCOMPLETE:
            if not conn.continued and expects_continue(conn.received):
                conn.continued = True
                with contextlib.suppress(OSError):
                    client.send(b"HTTP/1.1 100 Continue\r\n\r\n")
            try:
                data = client.recv(65536)
            except BlockingIOError:
                return
            except OSError:
                data = b""
            if not data:
                self._drop(conn)
                return
            conn.received += data
            state = request_state(conn.received)
        if state is COMPLETE:
            self._stop_waiting(conn)
            super().enqueue_req(conn)
            return
        with contextlib.suppress(OSError):
            client.send(
                f"HTTP/1.1 {state}\r\nConnection: close\r\n"
                "Content-Length: 0\r\n\r\n".encode()
            )
        self._drop(conn, graceful=True)

    def _stop_waiting(self, conn):
        del self.waiting[conn]
        self.poller.unregister(conn.sock)

    def _drop(self, conn, graceful=False):
        self._stop_waiting(conn)
        self.nr_conns -= 1
        conn.close(graceful=graceful)

    def murder_pending(self):
        """Close connections whose request did not arrive in time."""
        super().murder_pending()
        now = time.monotonic()
        while self.waiting:
            conn = next(iter(self.waiting))
            if conn.deadline > now and self.alive:
                break
            self._drop(conn)

    def handle(self, conn):
        """Runs in a thread, with the complete request at hand."""
        if isinstance(conn, PanelConn):
            conn.data_ready = True
            conn.init()
            conn.parser.unreader.unread(bytes(conn.received))
            conn.received.clear()
        return super().handle(conn)
