"""The panel under a real Gunicorn: slow clients and the worker count check."""

import os
import re
import selectors
import socket
import subprocess
import sys
import time
from collections import OrderedDict
from contextlib import closing
from pathlib import Path

import pytest

import panel_worker

pytest.importorskip("gunicorn")

ROOT = Path(__file__).resolve().parent.parent
GET = b"GET /login HTTP/1.1\r\nHost: x\r\n%s\r\n"


def _request_state(*parts):
    return panel_worker.request_state(b"".join(parts))


def test_request_state():
    post = b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\n"
    assert _request_state(b"") is panel_worker.INCOMPLETE
    assert _request_state(b"GET / HTTP/1.1\r\nHost: x\r\n") is panel_worker.INCOMPLETE
    assert _request_state(GET % b"") is panel_worker.COMPLETE
    assert _request_state(post, b"ab") is panel_worker.INCOMPLETE
    assert _request_state(post, b"abc") is panel_worker.COMPLETE
    assert _request_state(post, b"abcGET /") is panel_worker.COMPLETE


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (b"Transfer-Encoding: chunked\r\n", panel_worker.LENGTH_REQUIRED),
        (b"Content-Length: 70000\r\n", panel_worker.BODY_TOO_LARGE),
        (b"Content-Length: " + b"9" * 5000 + b"\r\n", panel_worker.BODY_TOO_LARGE),
        (b"Content-Length: " + b"0" * 5000 + b"\r\n", panel_worker.COMPLETE),
        (b"Content-Length: 0000000042\r\n", panel_worker.INCOMPLETE),
        # Gunicorn rejects these itself, without reading a body.
        (b"Content-Length: -1\r\n", panel_worker.COMPLETE),
        (b"X: " + b"a" * 70000 + b"\r\n", panel_worker.HEAD_TOO_LARGE),
    ],
)
def test_refused_requests(header, expected):
    assert _request_state(GET % header) is expected


def _env(**extra):
    env = {
        **os.environ,
        "SECRET_KEY": "test-secret-key-for-the-panel-worker-0123",
        "PASSWORD": "test-password-for-the-panel-worker",
        "LRTMP2_API_TOKEN": "test-api-token-for-the-panel-worker-0123",
        "RATELIMIT_STORAGE_URI": "memory://",
        "PYTHONUNBUFFERED": "1",
        **extra,
    }
    for name in ("GUNICORN_CMD_ARGS", "WEB_CONCURRENCY"):
        if name not in extra:
            env.pop(name, None)
    return env


def _gunicorn(*args, env):
    return subprocess.Popen(
        [sys.executable, "-m", "gunicorn", *args, "app:app"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )


def _stop(process):
    process.terminate()
    try:
        return process.communicate(timeout=20)[0]
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate()[0]


@pytest.fixture(scope="module")
def panel():
    process = _gunicorn(
        "--bind=127.0.0.1:0",
        "--worker-class=panel_worker.PanelWorker",
        "--threads=2",
        env=_env(),
    )
    output = []
    for line in process.stdout:
        output.append(line)
        match = re.search(r"Listening at: http://127\.0\.0\.1:(\d+)", line)
        if match:
            break
    else:
        pytest.fail("Gunicorn did not start:\n" + "".join(output))
    yield int(match.group(1))
    _stop(process)


def _connect(port, data=b""):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.sendall(data)
    return sock


def _read_all(sock):
    data = b""
    while chunk := sock.recv(65536):
        data += chunk
    return data


def _login_page(port):
    with closing(_connect(port, GET % b"Connection: close\r\n")) as sock:
        return _read_all(sock)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"GET /login HTTP/1.1\r\nHost: x\r\n",
        b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\nuser",
    ],
    ids=["silent", "half a head", "half a body"],
)
def test_unfinished_requests_do_not_block_the_panel(panel, data):
    # More than are kept at once, so the oldest ones have to give way too.
    slow = [_connect(panel, data) for _ in range(panel_worker.MAX_WAITING + 20)]
    try:
        started = time.monotonic()
        for _ in range(5):
            assert _login_page(panel).startswith(b"HTTP/1.1 200")
        assert time.monotonic() - started < 5
        slow[0].settimeout(5)
        assert slow[0].recv(1) == b""
    finally:
        for sock in slow:
            sock.close()


def test_clients_that_do_not_read_do_not_block_the_panel(panel):
    request = b"GET /static/js/bootstrap.bundle.min.js HTTP/1.1\r\nHost: x\r\n\r\n"
    slow = []
    try:
        for _ in range(6):
            sock = socket.socket()
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            sock.connect(("127.0.0.1", panel))
            sock.sendall(request)
            slow.append(sock)
        started = time.monotonic()
        assert _login_page(panel).startswith(b"HTTP/1.1 200")
        assert time.monotonic() - started < 5
    finally:
        for sock in slow:
            sock.close()


def test_requests_in_pieces_and_on_one_connection(panel):
    with closing(_connect(panel)) as sock:
        for part in (b"GET /login HT", b"TP/1.1\r\nHost: x\r\n", b"\r\n"):
            sock.sendall(part)
            time.sleep(0.05)
        assert sock.recv(65536).startswith(b"HTTP/1.1 200")
    # Two requests at once: the second one arrives with the first.
    with closing(_connect(panel, GET % b"" + GET % b"Connection: close\r\n")) as sock:
        assert _read_all(sock).count(b"HTTP/1.1 200") == 2


def test_a_form_reaches_the_application(panel):
    body = b"username=admin&password=wrong"
    head = (
        b"POST /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: %d\r\n\r\n" % len(body)
    )
    with closing(_connect(panel, head)) as sock:
        time.sleep(0.05)
        sock.sendall(body)
        answer = _read_all(sock)
    # The CSRF check of the login route answers, not the worker.
    assert b"csrf" in answer.lower() or b"expired" in answer.lower(), answer[:500]


def test_a_client_may_wait_for_100_continue(panel):
    head = (
        b"POST /login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n"
        b"Content-Length: 3\r\nConnection: close\r\n\r\n"
    )
    with closing(_connect(panel, head)) as sock:
        assert sock.recv(65536) == b"HTTP/1.1 100 Continue\r\n\r\n"
        sock.sendall(b"a=b")
        assert b"HTTP/1.1 400" in _read_all(sock)


def test_an_event_of_a_dropped_connection_is_ignored():
    from gunicorn.config import Config

    worker = panel_worker.PanelWorker.__new__(panel_worker.PanelWorker)
    worker.waiting = OrderedDict()
    worker.nr_conns = 1
    ours, theirs = socket.socketpair()
    with closing(theirs), selectors.DefaultSelector() as worker.poller:
        conn = panel_worker.PanelConn(Config(), ours, ("127.0.0.1", 1), ("127.0.0.1", 2))
        worker.enqueue_req(conn)
        theirs.sendall(b"GET /")
        [(key, _)] = worker.poller.select(timeout=5)
        worker._drop(conn)
        key.data(key.fileobj)
    assert worker.nr_conns == 0


def test_chunked_bodies_are_refused(panel):
    request = b"POST /login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
    with closing(_connect(panel, request)) as sock:
        assert _read_all(sock).startswith(b"HTTP/1.1 411")


@pytest.mark.parametrize(
    ("args", "env", "config_file"),
    [
        (["--workers=2"], {}, None),
        (["--workers=2", "--preload"], {}, None),
        ([], {"GUNICORN_CMD_ARGS": "--workers=2"}, None),
        ([], {"WEB_CONCURRENCY": "2"}, None),
        ([], {}, "import os\nworkers = 1 + len([os.getpid()])\n"),
        ([], {}, "from config import Config\nworkers = 2\n"),
    ],
    ids=[
        "argument",
        "preload",
        "GUNICORN_CMD_ARGS",
        "WEB_CONCURRENCY",
        "config file",
        "config file with the panel's config",
    ],
)
def test_several_workers_need_a_shared_backend(tmp_path, args, env, config_file):
    if config_file:
        path = tmp_path / "gunicorn.conf.py"
        path.write_text(config_file, encoding="utf-8")
        args = [*args, f"--config={path}"]
    process = _gunicorn("--bind=127.0.0.1:0", *args, env=_env(**env))
    # Gunicorn starts a worker that exited again, so the output does not end.
    time.sleep(4)
    output = _stop(process)
    assert "bypasses login rate limits with multiple Gunicorn workers" in output


def test_several_workers_start_with_redis():
    process = _gunicorn(
        "--bind=127.0.0.1:0",
        "--workers=2",
        env=_env(RATELIMIT_STORAGE_URI="redis://127.0.0.1:1/0"),
    )
    time.sleep(4)
    assert process.poll() is None, process.communicate()[0]
    assert "CONFIG ERROR" not in _stop(process)
