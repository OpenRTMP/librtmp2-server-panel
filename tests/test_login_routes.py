import os
import re
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from flask_test_utils import configure_testing_app

from lrtmp2_client import Lrtmp2RateLimitError
from session_store import SessionBackendUnavailable


@contextmanager
def _logged_in_client_with_mock_store():
    """Yield (client, store) for a logged-in session backed by a mocked store.

    The store's is_valid() returns True by default; set
    store.is_valid.side_effect to simulate a backend outage.
    """
    with patch("app.Lrtmp2Client") as mock_client_cls, patch(
        "app.create_session_store"
    ) as create_store:
        mock_client_cls.return_value.health.return_value = {"rtmps_enabled": False}
        mock_client_cls.return_value.list_streams.return_value = []
        store = create_store.return_value
        store.is_valid.return_value = True

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        application.config["REQUIRE_LOGIN"] = True
        client = application.test_client()

        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        yield client, store


@pytest.fixture
def login_required_app():
    with patch("app.Lrtmp2Client") as mock_client_cls:
        mock_client_cls.return_value.health.return_value = {"rtmps_enabled": False}
        mock_client_cls.return_value.list_streams.return_value = []

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        application.config["REQUIRE_LOGIN"] = True
        yield application.test_client()


def test_login_page_renders_without_session():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        application.config["TESTING"] = True
        client = application.test_client()
        r = client.get("/login")
        assert r.status_code == 200


def test_security_headers_on_html_responses():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        application.config["TESTING"] = True
        client = application.test_client()
        r = client.get("/login")
        assert r.headers.get("X-Frame-Options") == "DENY"
        assert r.headers.get("Content-Security-Policy") == "frame-ancestors 'none'"
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("Referrer-Policy") == "same-origin"
        assert r.headers.get("Cache-Control") == "no-store"


def test_https_login_with_csrf_enabled_and_referrer(monkeypatch):
    """HTTPS form POSTs need a Referer when WTF_CSRF_SSL_STRICT is on.

    Browsers omit Referer when the document policy is no-referrer; same-origin
    (set in base.html and set_security_headers) keeps same-origin POST referrers.
    """
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        application.config["TESTING"] = True
        application.config["WTF_CSRF_ENABLED"] = True
        application.config["REQUIRE_LOGIN"] = True
        client = application.test_client()

        login_page = client.get("/login", base_url="https://localhost")
        assert login_page.headers.get("Referrer-Policy") == "same-origin"
        token_match = re.search(
            r'name="csrf_token" value="([^"]+)"',
            login_page.data.decode(),
        )
        assert token_match is not None
        csrf_token = token_match.group(1)

        response = client.post(
            "/login",
            data={
                "csrf_token": csrf_token,
                "username": "admin",
                "password": os.environ["PASSWORD"],
            },
            base_url="https://localhost",
            headers={"Referer": "https://localhost/login"},
        )
        assert response.status_code == 302
        assert "/login" not in response.headers["Location"]


def test_cache_control_no_store_on_json_responses(app_client):
    """JSON stats responses may carry stream keys and must not be cached."""
    client, mock_api = app_client
    mock_api.stream_stats_by_id.return_value = {"stats_key": "secret"}
    r = client.get("/streams/s1/stats.json")
    assert r.headers.get("Cache-Control") == "no-store"


def _attempt_login_rate_limit_in_subprocess(queue):
    """Run login attempts in a child process for memory:// rate-limit isolation tests."""
    with patch("app.Lrtmp2Client"), patch("app.Config.RATELIMIT_STORAGE_URI", "memory://"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()
        accepted = 0
        for i in range(8):
            r = client.post(
                "/login",
                data={"username": "admin", "password": f"wrong-password-{i}"},
            )
            if r.status_code == 200 and b"Invalid credentials" in r.data:
                accepted += 1
        queue.put(accepted)


def test_login_rate_limit_blocks_missing_csrf_token():
    """POST /login without csrf_token must count toward the 5/min login cap."""
    with patch("app.Lrtmp2Client"), patch("app.Config.RATELIMIT_STORAGE_URI", "memory://"):
        import app as app_module

        application = app_module.create_app()
        application.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
        client = application.test_client()
        for i in range(5):
            r = client.post(
                "/login",
                data={"username": "admin", "password": f"wrong-password-{i}"},
            )
            assert r.status_code == 400

        r = client.post(
            "/login",
            data={"username": "admin", "password": "wrong-password-final"},
        )
        assert r.status_code == 429


def test_login_rate_limit_blocks_after_five_attempts():
    with patch("app.Lrtmp2Client"), patch("app.Config.RATELIMIT_STORAGE_URI", "memory://"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()
        for i in range(5):
            r = client.post(
                "/login",
                data={"username": "admin", "password": f"wrong-password-{i}"},
            )
            assert r.status_code == 200
            assert b"Invalid credentials" in r.data

        r = client.post(
            "/login",
            data={"username": "admin", "password": "wrong-password-final"},
        )
        assert r.status_code == 429


def test_login_rate_limit_is_per_process_with_memory_storage():
    """Documents why docker-compose defaults to a shared redis:// limiter backend."""
    from multiprocessing import Process, Queue

    queue = Queue()
    workers = [
        Process(target=_attempt_login_rate_limit_in_subprocess, args=(queue,))
        for _ in range(3)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(timeout=30)

    alive = [worker for worker in workers if worker.is_alive()]
    for worker in alive:
        worker.terminate()
        worker.join()

    assert not alive, "Login rate-limit workers timed out"
    assert all(worker.exitcode == 0 for worker in workers)

    accepted_per_worker = [queue.get(timeout=5) for _ in workers]
    assert accepted_per_worker == [5, 5, 5]
    assert sum(accepted_per_worker) == 15


def test_login_rejects_bad_password():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()
        r = client.post(
            "/login",
            data={"username": "admin", "password": "wrong-password-value"},
        )
        assert r.status_code == 200
        assert b"Invalid credentials" in r.data


def test_login_accepts_valid_credentials():
    with patch("app.Lrtmp2Client") as mock_client_cls:
        mock_client_cls.return_value.health.return_value = {"rtmps_enabled": False}
        mock_client_cls.return_value.list_streams.return_value = []

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()
        r = client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        assert r.status_code == 302
        assert r.headers["Location"].endswith("/")

        with client.session_transaction() as sess:
            assert sess.get("_permanent") is True
            assert sess.get("logged_in") is True
            assert sess.get("session_token")
            assert sess.get("username") == "admin"


def test_logout_returns_error_without_clearing_session_when_backend_revoke_fails():
    with patch("app.Lrtmp2Client") as mock_client_cls, patch(
        "app.create_session_store"
    ) as create_store:
        mock_client_cls.return_value.health.return_value = {"rtmps_enabled": False}
        mock_client_cls.return_value.list_streams.return_value = []
        store = create_store.return_value
        store.is_valid.return_value = True
        store.revoke.side_effect = SessionBackendUnavailable(
            "Session backend unavailable"
        )

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()

        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        stolen = client.get_cookie("session")

        with patch.object(application.logger, "error") as log_error:
            response = client.post("/logout")

        assert response.status_code == 302
        assert response.headers["Location"].endswith("/")
        assert b"still active" in client.get(response.headers["Location"]).data
        log_error.assert_called_once()
        store.revoke.assert_called_once()

        attacker = application.test_client()
        attacker.set_cookie("session", stolen.value, domain="localhost", path="/")
        attacker_response = attacker.get("/")
        assert attacker_response.status_code == 200


def test_logout_invalidates_stolen_session_cookie():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()

        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        stolen = client.get_cookie("session")

        client.post("/logout")

        attacker = application.test_client()
        attacker.set_cookie("session", stolen.value, domain="localhost", path="/")
        r = attacker.get("/")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]


def test_login_invalidates_previous_session_cookie():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)

        first = application.test_client()
        first.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        old_cookie = first.get_cookie("session")

        second = application.test_client()
        second.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )

        attacker = application.test_client()
        attacker.set_cookie("session", old_cookie.value, domain="localhost", path="/")
        r = attacker.get("/")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]


def test_username_change_invalidates_stolen_session_cookie():
    with patch("app.Lrtmp2Client") as mock_client_cls:
        mock_client_cls.return_value.health.return_value = {"rtmps_enabled": False}
        mock_client_cls.return_value.list_streams.return_value = []

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()

        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        stolen = client.get_cookie("session")

        application.config["USERNAME"] = "rotated-admin"

        attacker = application.test_client()
        attacker.set_cookie("session", stolen.value, domain="localhost", path="/")
        r = attacker.get("/")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]


def test_api_token_change_invalidates_stolen_session_cookie():
    with patch("app.Lrtmp2Client") as mock_client_cls:
        mock_client_cls.return_value.health.return_value = {"rtmps_enabled": False}
        mock_client_cls.return_value.list_streams.return_value = []

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()

        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        stolen = client.get_cookie("session")

        application.config["LRTMP2_API_TOKEN"] = "rotated-api-token-for-session-invalidation"

        attacker = application.test_client()
        attacker.set_cookie("session", stolen.value, domain="localhost", path="/")
        r = attacker.get("/")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]


def test_create_app_applies_eight_hour_session_lifetime():
    with patch("app.Lrtmp2Client"):
        import app as app_module
        from datetime import timedelta

        application = app_module.create_app()
        assert application.config["PERMANENT_SESSION_LIFETIME"] == timedelta(hours=8)


def test_create_app_applies_session_cookie_secure_from_config(monkeypatch):
    with patch("app.Lrtmp2Client"):
        import app as app_module

        monkeypatch.setattr(app_module.Config, "SESSION_COOKIE_SECURE", True)
        application = app_module.create_app()
        assert application.config["SESSION_COOKIE_SECURE"] is True


def test_login_csrf_token_is_reused_across_tabs():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()

        first = client.get("/login").get_data(as_text=True)
        second_response = client.get("/login")
        second = second_response.get_data(as_text=True)
        first_token = re.search(r'name="csrf_token" value="([^"]+)"', first).group(1)
        second_token = re.search(r'name="csrf_token" value="([^"]+)"', second).group(1)
        assert first_token == second_token
        assert len(first_token) >= 32
        assert not any(
            cookie.startswith("login_csrf=")
            for cookie in second_response.headers.getlist("Set-Cookie")
        )


def test_login_rejects_non_ascii_csrf_token():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        application.config.update(TESTING=True, WTF_CSRF_ENABLED=True)
        client = application.test_client()

        client.get("/login")
        response = client.post(
            "/login",
            data={
                "csrf_token": "é",
                "username": "admin",
                "password": os.environ["PASSWORD"],
            },
        )
        assert response.status_code == 400


def test_login_form_always_posts_to_login():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        page = application.test_client().get("/login").get_data(as_text=True)

    assert 'action="/login"' in page


def test_login_get_does_not_create_a_session_cookie():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)

        # A cookieless cross-site navigation must only receive the login CSRF
        # cookie, never a fresh Flask session.
        cookieless = application.test_client()
        response = cookieless.get("/login")
        assert response.status_code == 200
        set_cookies = response.headers.getlist("Set-Cookie")
        assert not any(cookie.startswith("session=") for cookie in set_cookies)
        assert any(cookie.startswith("login_csrf=") for cookie in set_cookies)

        client = application.test_client()
        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        with client.session_transaction() as sess:
            token_before = sess["session_token"]

        response = client.get("/login")
        assert response.status_code == 200
        with client.session_transaction() as sess:
            assert sess["session_token"] == token_before
        assert application.config["SESSION_COOKIE_SAMESITE"] == "Strict"


def test_logout_clears_session(login_required_app):
    client = login_required_app
    client.post(
        "/login",
        data={"username": "admin", "password": os.environ["PASSWORD"]},
    )
    r = client.post("/logout")
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]

    r2 = client.get("/")
    assert r2.status_code == 302
    assert "/login" in r2.headers["Location"]


def test_index_requires_login_by_default():
    with patch("app.Lrtmp2Client"):
        import app as app_module

        application = app_module.create_app()
        application.config["TESTING"] = True
        client = application.test_client()
        r = client.get("/")
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]


def test_index_requires_login_when_not_authenticated(login_required_app):
    r = login_required_app.get("/")
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_stream_stats_json_returns_data(app_client):
    client, mock_api = app_client
    mock_api.stream_stats_by_id.return_value = {"id": "s1", "live": False}

    r = client.get("/streams/s1/stats.json")
    assert r.status_code == 200
    assert r.get_json()["id"] == "s1"
    mock_api.stream_stats_by_id.assert_called_once_with("s1")


def test_stream_stats_json_api_failure_returns_502(app_client):
    from lrtmp2_client import Lrtmp2ApiError

    client, mock_api = app_client
    mock_api.stream_stats_by_id.side_effect = Lrtmp2ApiError("down")

    r = client.get("/streams/s1/stats.json")
    assert r.status_code == 502
    assert r.get_json() == {"error": "Failed to fetch stats"}


def test_stream_stats_json_maps_upstream_rate_limit_to_429(app_client):
    client, mock_api = app_client
    mock_api.stream_stats_by_id.side_effect = Lrtmp2RateLimitError(
        "stats failed (HTTP 429)", "30"
    )
    r = client.get("/streams/s1/stats.json")
    assert r.status_code == 429
    assert r.headers["Retry-After"] == "30"


def test_stream_stats_json_scoped_rate_limit_is_per_stream(app_client):
    """Each stream_id gets its own 25/min bucket (scripts.js polls every 3s)."""
    client, mock_api = app_client
    mock_api.stream_stats_by_id.return_value = {"streams": []}

    for stream_id in ("s1", "s2", "s3"):
        for _ in range(20):
            r = client.get(f"/streams/{stream_id}/stats.json")
            assert r.status_code == 200


def test_stream_stats_json_not_capped_by_default_limit(app_client):
    """Six streams polling ~20/min must not hit the global 100/min default limit."""
    client, mock_api = app_client
    mock_api.stream_stats_by_id.return_value = {"streams": []}

    for i in range(120):
        stream_id = f"s{(i % 6) + 1}"
        r = client.get(f"/streams/{stream_id}/stats.json")
        assert r.status_code == 200


def test_stats_ip_rate_limit_returns_429_with_low_limit(monkeypatch):
    with patch("app.Lrtmp2Client") as mock_client_cls, patch(
        "app.Config.RATELIMIT_STORAGE_URI", "memory://"
    ):
        mock_api = mock_client_cls.return_value
        mock_api.health.return_value = {"rtmps_enabled": False}
        mock_api.list_streams.return_value = []
        mock_api.stream_stats_by_id.return_value = {"streams": []}

        import app as app_module

        monkeypatch.setattr(app_module.Config, "STATS_RATE_LIMIT_PER_IP", 3)
        monkeypatch.setattr(app_module.Config, "STATS_RATE_LIMIT_PER_STREAM", 100)
        monkeypatch.setattr(app_module.Config, "SESSION_COOKIE_SECURE", False)
        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()
        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )

        for _ in range(3):
            r = client.get("/streams/s1/stats.json")
            assert r.status_code == 200

        r = client.get("/streams/s1/stats.json")
        assert r.status_code == 429


def test_index_accessible_without_login_when_require_login_disabled(monkeypatch):
    with patch("app.Lrtmp2Client") as mock_client_cls:
        mock_client_cls.return_value.health.return_value = {"rtmps_enabled": False}
        mock_client_cls.return_value.list_streams.return_value = []

        import app as app_module

        monkeypatch.setattr(app_module.Config, "REQUIRE_LOGIN", False)
        monkeypatch.setattr(app_module.Config, "SESSION_COOKIE_SECURE", False)
        application = app_module.create_app()
        application.config["TESTING"] = True
        client = application.test_client()

        r = client.get("/")
        assert r.status_code == 200
        mock_client_cls.return_value.list_streams.assert_called_once()


def test_invalid_stream_stats_skip_per_stream_rate_limit(app_client):
    """Invalid stream IDs are rejected without consuming per-stream buckets."""
    client, _mock_api = app_client
    for i in range(30):
        r = client.get(f"/streams/bad!{i}/stats.json")
        assert r.status_code == 400
        assert r.status_code != 429


def test_unauthenticated_stats_requests_do_not_consume_rate_limit():
    with patch("app.Lrtmp2Client") as mock_client_cls, patch(
        "app.Config.RATELIMIT_STORAGE_URI", "memory://"
    ):
        mock_api = mock_client_cls.return_value
        mock_api.health.return_value = {"rtmps_enabled": False}
        mock_api.list_streams.return_value = []
        mock_api.stream_stats_by_id.return_value = {"streams": []}

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        application.config["REQUIRE_LOGIN"] = True
        client = application.test_client()

        for _ in range(30):
            r = client.get("/streams/s1/stats.json")
            # JSON callers get a machine-readable 401 (not the HTML login
            # redirect) so the poller can detect the expired session.
            assert r.status_code == 401
            assert r.status_code != 429

        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )
        for _ in range(20):
            r = client.get("/streams/s1/stats.json")
            assert r.status_code == 200


def test_unauthenticated_stats_requests_are_bounded_by_the_default_limit():
    """Anonymous stats polling must not bypass every rate limiter.

    The route is exempt from the site-wide default so a logged-in dashboard can
    use the scoped budgets; unauthenticated requests are exempt from those
    scoped budgets, so they need their own bounded bucket.
    """
    with patch("app.Lrtmp2Client") as mock_client_cls, patch(
        "app.Config.RATELIMIT_STORAGE_URI", "memory://"
    ):
        mock_api = mock_client_cls.return_value
        mock_api.health.return_value = {"rtmps_enabled": False}
        mock_api.list_streams.return_value = []
        mock_api.stream_stats_by_id.return_value = {"streams": []}

        import app as app_module

        application = app_module.create_app()
        configure_testing_app(application)
        application.config["REQUIRE_LOGIN"] = True
        client = application.test_client()

        statuses = [
            client.get("/streams/s1/stats.json").status_code for _ in range(110)
        ]
        assert statuses.count(429) >= 1
        assert statuses[0] == 401


def test_create_stream_get_renders_form(app_client):
    client, _mock_api = app_client
    r = client.get("/streams/new")
    assert r.status_code == 200


def test_auth_check_returns_503_without_clearing_session_when_backend_unavailable():
    with _logged_in_client_with_mock_store() as (client, store):
        with client.session_transaction() as sess:
            token = sess["session_token"]

        store.is_valid.side_effect = SessionBackendUnavailable(
            "Session backend unavailable"
        )

        with patch.object(client.application.logger, "error") as log_error:
            response = client.get("/")

        assert response.status_code == 503
        assert b"temporarily unavailable" in response.data
        log_error.assert_called_once()
        store.revoke.assert_not_called()

        with client.session_transaction() as sess:
            assert sess.get("logged_in") is True
            assert sess.get("session_token") == token

        store.is_valid.side_effect = None
        store.is_valid.return_value = True

        recovered = client.get("/")
        assert recovered.status_code == 200


def test_stats_ip_rate_limit_exempt_check_handles_backend_unavailable():
    """Stats polling stays a controlled 503 (never an unhandled 500) when the
    session backend is unavailable, covering the stats.json route's IP rate
    limiter exempt_when, which also calls _session_is_authenticated() and
    must handle SessionBackendUnavailable rather than let it propagate.
    """
    with _logged_in_client_with_mock_store() as (client, store):
        store.is_valid.side_effect = SessionBackendUnavailable(
            "Session backend unavailable"
        )

        response = client.get("/streams/s1/stats.json")
        assert response.status_code == 503
