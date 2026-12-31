import hashlib
import hmac
import ipaddress
import logging
import math
import re
import secrets
import threading
from functools import wraps
from urllib.parse import urlencode, urlsplit, urlunsplit

from flask import (
    Flask,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_limiter import Limiter
from flask_limiter.constants import ExemptionScope
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.middleware.proxy_fix import ProxyFix

from config import (
    Config,
    RATELIMIT_MEMORY_URI,
    client_ip_for_rate_limit,
    require_shared_ratelimit_storage,
    shorten_ip,
    shorten_key,
)
from lrtmp2_client import (
    Lrtmp2ApiError,
    Lrtmp2Client,
    Lrtmp2RateLimitError,
)
from session_store import (
    SessionBackendUnavailable,
    create_session_store,
    session_is_valid,
)

# Captured at import time so tests that `patch("app.Lrtmp2Client")` to mock
# the API client (the pattern used throughout this test suite) don't also
# replace this static, data-only helper with a MagicMock — an unconfigured
# MagicMock call is truthy, which would make every cluster-enabled check
# below always report "enabled" regardless of the mocked health payload.
_cluster_enabled_from_health = Lrtmp2Client.cluster_enabled_from_health


STREAM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
APP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
VIEWER_ID_RE = re.compile(r"^vi_[0-9a-f]{32}$")
DISPLAY_NAME_MAX_LEN = 128
MIN_ACCESS_KEY_LEN = 32
# Upstream stream/node ids are Rust Strings; anything else (an object or an
# array) is a malformed payload and cannot be used as a dict key.
CLUSTER_KEY_TYPES = (str, int, float, bool)
CLUSTER_TEMPLATE = "cluster.html"
INDEX_HTML = "index.html"
CREATE_STREAM_HTML = "create_stream.html"
LOGIN_HTML = "login.html"
LOGIN_PATH = "/login"
# Double-submit CSRF for the login form: the token lives in this cookie and in
# the form, so GET /login never has to write the Flask session (which is
# SameSite=Strict and absent on a cross-site top-level navigation).
LOGIN_CSRF_COOKIE = "login_csrf"
LOGIN_CSRF_MAX_AGE = 3600
# Shape of a `secrets.token_urlsafe(32)` value, used to reject a forged or
# truncated cookie before it is compared or echoed into the form.
LOGIN_CSRF_TOKEN_PATTERN = r"[A-Za-z0-9_-]{32,128}"
ERR_INVALID_STREAM_ID = "Invalid stream ID"
# Site-wide Flask-Limiter budget. Kept as one constant so the stats route's
# unauthenticated fallback cannot drift from the Limiter default.
DEFAULT_RATE_LIMIT = "100 per minute"

ACCESS_KEY_HELP = (
    f"Must be {MIN_ACCESS_KEY_LEN}-63 characters and use only letters, numbers, dots, "
    "underscores, or hyphens."
)
DIRECT_REMOTE_ADDR_KEY = "openrtmp.direct_remote_addr"
# The Docker image runs one worker with four threads. Each draining
# delete can block a thread for up to DELETE_STREAM_DRAIN_WAIT_SECONDS (plus
# one admin DELETE budget) while polling librtmp2-server — keep --timeout ≥
# DELETE_ROUTE_MIN_GUNICORN_TIMEOUT_SECONDS. Cap concurrent drain operations so
# worker threads remain available for login, navigation, and stats polling.
MAX_CONCURRENT_STREAM_DELETE_DRAINS = 2
_stream_delete_drain_slots = threading.BoundedSemaphore(MAX_CONCURRENT_STREAM_DELETE_DRAINS)


class _PreserveDirectRemoteAddr:
    """Record the TCP peer address before ProxyFix may replace REMOTE_ADDR."""

    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        environ[DIRECT_REMOTE_ADDR_KEY] = environ.get("REMOTE_ADDR", "")
        return self.app(environ, start_response)


def _is_valid_stream_id(value):
    return bool(STREAM_ID_RE.fullmatch(value or ""))


def _is_valid_app_name(value):
    return bool(APP_NAME_RE.fullmatch(value or ""))


def _is_valid_viewer_id(value):
    return bool(VIEWER_ID_RE.fullmatch(value or ""))


def _is_valid_display_name(value):
    if not isinstance(value, str) or not value:
        return False
    if len(value) > DISPLAY_NAME_MAX_LEN:
        return False
    # Reject the whole Unicode ``Cc`` category (C0 controls, DEL and the C1
    # block U+0080-U+009F), matching librtmp2-server's ``char::is_control``
    # check so a pasted C1 character is caught locally instead of upstream.
    return all(
        32 <= ord(ch) and not 127 <= ord(ch) <= 159
        for ch in value
    )


def _is_valid_access_key(value):
    return _is_valid_stream_id(value) and len(value) >= MIN_ACCESS_KEY_LEN


def _cluster_key(value):
    """Return a dict key that keeps equally-valued ids of different types apart.

    ``1``, ``1.0`` and ``True`` are equal and hash-equal in Python, so a plain
    id would let one entry overwrite another and attach its cluster metadata to
    the wrong stream. Qualifying by type keeps them distinct; the caller still
    rejects ids that are not hashable scalars.
    """
    return (type(value).__name__, value)


def _is_usable_id(value):
    """Return True when an upstream id can fill a ``url_for()`` rule argument.

    index.html builds its ``.../<id>/...`` links from upstream ids, and only a
    scalar id can fill one: the URL builder reads JSON null as a missing value
    and raises BuildError, while a container is a malformed upstream id that
    cannot address a stream. Same id set the cluster lookups accept.
    """
    return isinstance(value, CLUSTER_KEY_TYPES)


def _stream_id_matches(upstream_id, requested_id):
    """Return True when an upstream id denotes the requested stream id.

    The query string always yields a ``str`` while the panel deliberately keeps
    non-string scalar upstream ids usable, so a plain ``==`` comparison would
    report a created and listed stream as missing.
    """
    if upstream_id == requested_id:
        return True
    return _is_usable_id(upstream_id) and str(upstream_id) == str(requested_id)


def _optional_form_value(raw):
    if raw is None:
        return None
    stripped = str(raw).strip()
    return stripped or None


def _format_url_host(value):
    """Return a hostname/IP suitable for the authority component of an RTMP URL.

    IPv6 literals must be enclosed in brackets. Existing bracketed IPv6 values
    are normalized without double-bracketing; DNS names and IPv4 addresses are
    returned unchanged.
    """
    host = str(value or "").strip()
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return host
    if parsed.version == 6:
        return f"[{candidate}]"
    return candidate


def _credential_fingerprint(secret_key, username, password, api_token):
    """Stable marker for the active login credentials bound to a session.

    This is a keyed MAC, not a password-storage digest: SECRET_KEY is the
    HMAC key, so the fingerprint can't be brute-forced offline into the
    username/password even if it leaked. CodeQL's weak-sensitive-data-hashing
    query doesn't model HMAC's keyed construction and flags the password
    reaching hashlib.sha256 as if this were a fast, unkeyed password hash.
    """
    material = f"{username}\0{password}\0{api_token}"
    return hmac.new(
        secret_key.encode(),
        material.encode(),  # codeql[py/weak-sensitive-data-hashing]
        hashlib.sha256,
    ).hexdigest()


def _validate_optional_access_keys(publish_key, play_key, stats_key):
    fields = (
        ("publish_key", publish_key),
        ("play_key", play_key),
        ("stats_key", stats_key),
    )
    provided = []
    for label, value in fields:
        if value is None:
            continue
        if not _is_valid_access_key(value):
            return f"{label}: {ACCESS_KEY_HELP}"
        provided.append(value)
    if len(provided) != len(set(provided)):
        return "publish_key, play_key, and stats_key must be distinct when provided."
    return None


def _normalize_streams_list(streams):
    """Return a list of stream dicts; tolerate malformed API payloads."""
    if isinstance(streams, list):
        # index.html builds url_for() targets from stream.id, so an entry whose
        # id cannot fill one would raise BuildError and 500 the whole page. Any
        # other scalar id - including an upstream numeric or boolean one - is
        # usable and must keep rendering its row.
        return [
            item
            for item in streams
            if isinstance(item, dict) and _is_usable_id(item.get("id"))
        ]
    return []


def _as_number(value):
    """Return a finite float for numeric payload values, or None when the
    value is not numeric, overflows, or is NaN/Infinity."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            number = float(value)
        except OverflowError:
            return None
        return number if math.isfinite(number) else None
    if isinstance(value, str):
        try:
            number = float(value.strip())
        except (OverflowError, ValueError):
            return None
        return number if math.isfinite(number) else None
    return None


def _as_list(value):
    """Return a list for list payload values, or [] for anything else."""
    return value if isinstance(value, list) else []


def _normalize_cluster_metrics(cluster):
    """Sanitize cluster-level metrics that cluster.html formats as floats."""
    if not isinstance(cluster, dict):
        return None
    for container in (cluster, cluster.get("load")):
        if not isinstance(container, dict):
            continue
        for field in ("rx_mbps", "tx_mbps", "total_rx_mbps", "total_tx_mbps"):
            container[field] = _as_number(container.get(field))
    return cluster


def _append_api_error(current, error):
    text = str(error)
    return text if current is None else f"{current}; {text}"


# Loggers that follow LOG_LEVEL down to DEBUG; everything else stays at INFO+.
_PANEL_LOGGERS = ("lrtmp2_client", "session_store")


def _configure_logging(app):
    """Send panel, client and session-store logs to stderr at LOG_LEVEL.

    Gunicorn configures only its own loggers, so without this the panel's
    INFO lines (logins, stream changes) were never printed.
    """
    level = getattr(logging, app.config["LOG_LEVEL"])
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter(
                "[%(asctime)s] %(levelname)-7s %(name)s: %(message)s",
                "%Y-%m-%d %H:%M:%S",
            )
        )
        root.addHandler(handler)
    # DEBUG goes to the panel's own loggers only: third-party loggers such
    # as urllib3 log full request URLs at debug, and stats URLs carry the
    # stats key.
    root.setLevel(max(level, logging.INFO))
    for name in _PANEL_LOGGERS:
        logging.getLogger(name).setLevel(level)
    app.logger.setLevel(level)
    if not app.config["LOG_LEVEL_VALID"]:
        app.logger.warning("Ignoring invalid LOG_LEVEL; using INFO (expected 0-3 or a level name)")


def _api_url_for_log(url):
    """Drop any userinfo from the API URL before it is logged."""
    try:
        parts = urlsplit(url)
    except ValueError:
        # A malformed URL (e.g. an unterminated IPv6 bracket) must not stop
        # the panel from starting. The value is not echoed: it may embed
        # credentials.
        return "<invalid LRTMP2_API_URL>"
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:
        # A malformed port must not stop the panel from starting; the API
        # calls will report the bad URL themselves.
        port = None
    if port:
        host = f"{host}:{port}"
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


def _log_safe_ip(addr, prefixes):
    """Client address as LOG_IP wants it; anything unparsable is masked."""
    try:
        return str(shorten_ip(ipaddress.ip_address(addr), prefixes))
    except (TypeError, ValueError):
        return "unknown"


def _configure_proxy(app):
    trusted_proxy_count = app.config["TRUSTED_PROXY_COUNT"]
    if trusted_proxy_count:
        # Only trust forwarded client IP and scheme information from the exact
        # number of proxies configured by the operator. Keep this disabled by
        # default because trusting forwarded headers while port 8000 is directly
        # reachable would allow clients to spoof their source address.
        app.wsgi_app = ProxyFix(
            app.wsgi_app,
            x_for=trusted_proxy_count,
            x_proto=trusted_proxy_count,
        )
        app.logger.warning(
            "Forwarded client IP/scheme headers are trusted because "
            "TRUSTED_PROXY_COUNT is enabled. Ensure the panel is reachable "
            "only through the configured proxies."
        )

    # Must wrap the outermost app.wsgi_app so it captures the real TCP peer
    # address before ProxyFix overwrites REMOTE_ADDR from X-Forwarded-For.
    app.wsgi_app = _PreserveDirectRemoteAddr(app.wsgi_app)


def _configure_security_defaults(app):
    if app.config["RATELIMIT_STORAGE_URI"] == RATELIMIT_MEMORY_URI:
        app.logger.warning(
            f"RATELIMIT_STORAGE_URI={RATELIMIT_MEMORY_URI} is per worker process; "
            "use a shared backend such as redis:// for multi-worker deployments"
        )
    if not app.config["REQUIRE_LOGIN"]:
        app.logger.warning(
            "REQUIRE_LOGIN=False: the panel admin UI is open without authentication. "
            "Only disable login on trusted local networks."
        )

    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        # Keep the session Strict: the login form uses a double-submit CSRF
        # cookie instead, so GET /login never needs to write the session.
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=app.config["SESSION_COOKIE_SECURE"],
        PERMANENT_SESSION_LIFETIME=app.config["SESSION_LIFETIME"],
        # Flask-WTF's default one-hour token lifetime made every form on a
        # dashboard left open longer than that fail with a bare HTTP 400, even
        # though the login itself stays valid for SESSION_LIFETIME. The token is
        # bound to the session, so it can live exactly as long as the session.
        WTF_CSRF_TIME_LIMIT=int(app.config["SESSION_LIFETIME"].total_seconds()),
    )


class _PanelRuntime:
    """Request handlers and helpers bound to one Flask application instance."""

    def __init__(self, app):
        self.app = app
        self.client = Lrtmp2Client(
            app.config["LRTMP2_API_URL"],
            app.config["LRTMP2_API_TOKEN"],
        )
        self.session_store = create_session_store(app.config["RATELIMIT_STORAGE_URI"])
        self.limiter = Limiter(
            key_func=self._rate_limit_remote_addr,
            app=app,
            default_limits=[DEFAULT_RATE_LIMIT],
            storage_uri=app.config["RATELIMIT_STORAGE_URI"],
            # Bound how long a rate-limit check can block on the storage backend.
            # Without this, a Redis instance that's up but not responding hangs
            # every Gunicorn worker indefinitely. Ignored by memory://.
            storage_options={"socket_timeout": 2, "socket_connect_timeout": 2},
        )

    def register_post_csrf(self):
        self._register_stats_rate_limits()
        self.app.after_request(self.set_security_headers)
        self.app.register_error_handler(CSRFError, self.handle_csrf_error)
        self._register_limiter_storage_error_handler()
        self._register_routes()

    def _register_limiter_storage_error_handler(self):
        # limits' RedisStorage lets redis-py errors (connection refused,
        # timeouts, ...) escape the limiter's before_request hook, so a rate
        # limit backend outage would otherwise answer every request with an
        # unhandled 500. redis is only installed for shared (redis://) backends.
        try:
            import redis
        except ImportError:
            return
        exception_types = [redis.exceptions.RedisError]
        # redis-py's cluster client raises RedisClusterException, which is not
        # a subclass of RedisError; register it too so a cluster backend
        # outage gets the same controlled 503 instead of an unhandled 500.
        cluster_exception = getattr(
            redis.exceptions, "RedisClusterException", None
        )
        if cluster_exception is not None:
            exception_types.append(cluster_exception)
        for exception_type in exception_types:
            self.app.register_error_handler(
                exception_type,
                self.handle_limiter_storage_error,
            )

    def handle_limiter_storage_error(self, error):
        """Answer a rate-limit storage outage with the controlled 503 used for
        session-store outages instead of an unhandled 500."""
        self.app.logger.exception("Rate limit storage backend unavailable")
        return (
            "Authentication service temporarily unavailable. "
            "Please try again.",
            503,
        )

    def _rate_limit_remote_addr(self):
        """Rate-limit by real client IP, ignoring spoofed XFF from untrusted peers."""
        direct = request.environ.get(DIRECT_REMOTE_ADDR_KEY) or ""
        client_ip_header = self.app.config.get("TRUSTED_PROXY_CLIENT_IP_HEADER", "")
        proxy_client_ip = (
            request.headers.get(client_ip_header, "") if client_ip_header else ""
        )
        return client_ip_for_rate_limit(
            direct_addr=direct,
            forwarded_addr=get_remote_address(),
            trusted_proxy_count=self.app.config["TRUSTED_PROXY_COUNT"],
            trusted_networks=self.app.config["TRUSTED_PROXY_NETWORKS"],
            xff_header=request.headers.get("X-Forwarded-For", ""),
            proxy_client_ip=proxy_client_ip,
        )

    def _client_ip_for_log(self):
        return _log_safe_ip(
            self._rate_limit_remote_addr(), self.app.config["LOG_IP_PREFIXES"]
        )

    def _stats_rate_limit_key(self):
        """Per-stream bucket so polling many streams does not share one global cap."""
        stream_id = ""
        if request.view_args:
            stream_id = request.view_args.get("stream_id", "") or ""
        return f"{self._rate_limit_remote_addr()}:{stream_id}"

    @staticmethod
    def _login_post_rate_limit():
        # Intentionally empty. Flask-Limiter performs the check in before_request.
        pass

    def _register_login_rate_limit(self):
        # Enforce the login POST cap before CSRF validation. Flask-WTF rejects
        # missing tokens before the login view runs, so a route-level limit would
        # otherwise not count those attempts.
        hook = self.limiter.limit(
            "5 per minute",
            methods=["POST"],
            exempt_when=lambda: request.endpoint != "login",
            override_defaults=False,
        )(self._login_post_rate_limit)
        self.app.before_request(hook)

    def _session_ttl_seconds(self):
        return int(self.app.permanent_session_lifetime.total_seconds())

    def _revoke_session_token(self, *, fail_closed=False):
        token = session.pop("session_token", None)
        username = session.get("username")
        if not token or not username:
            return
        try:
            self.session_store.revoke(username, token)
        except SessionBackendUnavailable:
            if fail_closed:
                session["session_token"] = token
                raise

    def _establish_logged_in_session(self):
        token = secrets.token_hex(32)
        username = self.app.config["USERNAME"]
        # Persist the replacement token before touching the browser session. If
        # Redis is unavailable, the caller can return a controlled 503 while
        # preserving any currently valid login.
        self.session_store.replace_user_session(
            username,
            token,
            self._session_ttl_seconds(),
        )
        session.clear()
        session.permanent = True
        session["logged_in"] = True
        session["username"] = username
        session["session_token"] = token
        session["credential_fp"] = _credential_fingerprint(
            self.app.config["SECRET_KEY"],
            username,
            self.app.config["PASSWORD"],
            self.app.config["LRTMP2_API_TOKEN"],
        )

    def _session_is_authenticated(self, *, fail_closed=False):
        if not session.get("logged_in"):
            return False
        expected_fp = _credential_fingerprint(
            self.app.config["SECRET_KEY"],
            self.app.config["USERNAME"],
            self.app.config["PASSWORD"],
            self.app.config["LRTMP2_API_TOKEN"],
        )
        stored_fp = session.get("credential_fp")
        if not isinstance(stored_fp, str) or not hmac.compare_digest(stored_fp, expected_fp):
            self._revoke_session_token(fail_closed=fail_closed)
            session.clear()
            return False
        token = session.get("session_token")
        username = session.get("username")
        if not token or not username:
            session.clear()
            return False
        if not session_is_valid(
            self.session_store,
            username,
            token,
            fail_closed=True,
        ):
            self._revoke_session_token(fail_closed=fail_closed)
            session.clear()
            return False
        return True

    def login_required(self, view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if not self.app.config["REQUIRE_LOGIN"]:
                return view_func(*args, **kwargs)
            try:
                if not self._session_is_authenticated():
                    if request.path.endswith(".json"):
                        # JSON callers (e.g. the stats poller) cannot consume
                        # the login redirect's HTML, so answer them with a
                        # machine-readable 401 instead of a 302 to the page.
                        return jsonify({"error": "authentication required"}), 401
                    return redirect(url_for("login"))
            except SessionBackendUnavailable:
                self.app.logger.exception(
                    "Session backend unavailable during auth check"
                )
                return (
                    "Authentication service temporarily unavailable. "
                    "Please try again.",
                    503,
                )
            return view_func(*args, **kwargs)

        return wrapped

    def _stats_per_stream_rate_limit_exempt(self):
        if self.app.config["REQUIRE_LOGIN"]:
            try:
                if not self._session_is_authenticated():
                    return True
            except SessionBackendUnavailable:
                return True
        if not request.view_args:
            return False
        raw = request.view_args.get("stream_id", "") or ""
        return not _is_valid_stream_id(raw)

    def _stats_ip_rate_limit_exempt(self):
        if not self.app.config["REQUIRE_LOGIN"]:
            return False
        try:
            return not self._session_is_authenticated()
        except SessionBackendUnavailable:
            return True

    @staticmethod
    def _stream_stats_route_rate_limit_exempt():
        return request.endpoint != "stream_stats"

    @staticmethod
    def _stream_stats_rate_limit():
        # Intentionally empty: Flask-Limiter enforces both limits via decorators.
        pass

    def _register_stats_rate_limits(self):
        stats_ip_limit = f"{self.app.config['STATS_RATE_LIMIT_PER_IP']} per minute"
        stats_stream_limit = (
            f"{self.app.config['STATS_RATE_LIMIT_PER_STREAM']} per minute"
        )
        # The view is exempted from Flask-Limiter's default limit below so an
        # authenticated dashboard can poll more than 100 stats requests per
        # minute under the scoped budgets. Unauthenticated requests are exempt
        # from those scoped buckets, so this extra limit supplies the site-wide
        # default budget that the view-level exemption removes.
        hook = self.limiter.limit(
            DEFAULT_RATE_LIMIT,
            key_func=self._rate_limit_remote_addr,
            exempt_when=self._stats_unauthenticated_default_exempt,
        )(self._stream_stats_rate_limit)
        hook = self.limiter.limit(
            stats_stream_limit,
            key_func=self._stats_rate_limit_key,
            exempt_when=lambda: self._stream_stats_route_rate_limit_exempt()
            or self._stats_per_stream_rate_limit_exempt(),
        )(hook)
        hook = self.limiter.limit(
            stats_ip_limit,
            key_func=self._rate_limit_remote_addr,
            exempt_when=lambda: self._stream_stats_route_rate_limit_exempt()
            or self._stats_ip_rate_limit_exempt(),
        )(hook)
        self.app.before_request(hook)

    def _stats_unauthenticated_default_exempt(self):
        """Keep the default budget off authenticated stats polling only.

        An unauthenticated request is exempt from the scoped per-stream and
        per-IP stats budgets; applying the site-wide default here bounds an
        anonymous flood without capping a logged-in dashboard.
        """
        if request.endpoint != "stream_stats":
            return True
        if not self.app.config["REQUIRE_LOGIN"]:
            return True
        try:
            return self._session_is_authenticated()
        except SessionBackendUnavailable:
            # A session-store outage must not remove the anonymous budget.
            # The login gate still answers 503 for the requests that pass.
            return False

    def rtmps_from_health(self, health):
        """Derive RTMPS flags from an already-fetched /health payload."""
        configured_port = str(self.app.config.get("LRTMP2_RTMPS_PORT") or "")
        if not isinstance(health, dict) or not health.get("rtmps_enabled"):
            return False, configured_port or "1936"
        reported_port = str(health.get("rtmps_port") or "")
        return True, configured_port or reported_port or "1936"

    def rtmps_health(self):
        """Fetch /health and return RTMPS availability plus public port."""
        try:
            health = self.client.health()
        except Lrtmp2ApiError:
            return self.rtmps_from_health(None)
        return self.rtmps_from_health(health)

    def build_urls(self, stream, rtmps_on, rtmps_port):
        domain = _format_url_host(self.app.config["LRTMP2_DOMAIN"])
        port = self.app.config["LRTMP2_RTMP_PORT"]
        app_name = stream.get("app") or self.app.config["LRTMP2_APP"]
        publish_url = f"rtmp://{domain}:{port}/{app_name}"  # nosonar python:S5332
        raw_players = stream.get("players")
        if not isinstance(raw_players, list):
            raw_players = []
        # index.html and stream_created.html render every player's name, play URL
        # and play key, and _first_play_key reads the first entry, so the list is
        # kept intact. Only delete_player's URL needs an id, and index.html skips
        # that one form when the id cannot fill the rule.
        players = [dict(player) for player in raw_players if isinstance(player, dict)]
        stream["players"] = players
        self._add_player_urls(players, domain, port, app_name, rtmps_on, rtmps_port)
        first_play_key = self._first_play_key(stream, players)
        urls = {
            "publish_url": publish_url,
            "publish_key": stream.get("publish_key") or "",
            "play_url": f"rtmp://{domain}:{port}/{app_name}/{first_play_key}",  # nosonar python:S5332
            "play_key": first_play_key,
            "rtmps_enabled": rtmps_on,
            "stats_url": (
                f"{self.app.config['LRTMP2_STATS_URL']}/stats?"
                f"{urlencode({'key': stream.get('stats_key') or ''})}"
            ),
        }
        if rtmps_on:
            urls["publish_url_tls"] = f"rtmps://{domain}:{rtmps_port}/{app_name}"
            urls["play_url_tls"] = (
                f"rtmps://{domain}:{rtmps_port}/{app_name}/{first_play_key}"
            )
        return urls

    @staticmethod
    def _add_player_urls(players, domain, port, app_name, rtmps_on, rtmps_port):
        for player in players:
            player["play_url"] = f"rtmp://{domain}:{port}/{app_name}/{player.get('play_key') or ''}"  # NOSONAR python:S5332
            if rtmps_on:
                player["play_url_tls"] = (
                    f"rtmps://{domain}:{rtmps_port}/{app_name}/"
                    f"{player.get('play_key') or ''}"
                )

    @staticmethod
    def _first_play_key(stream, players):
        if players:
            return players[0].get("play_key") or ""
        return stream.get("play_key", "") or ""

    def _login_page(self, error=None, status=200):
        """Render the login form with a double-submit CSRF token.

        The token is stored in its own cookie instead of the Flask session, so
        a cookieless GET /login cannot mint a new session cookie and replace a
        live operator session (the session cookie stays SameSite=Strict).
        An existing token is reused so two login tabs do not invalidate each
        other's form.
        """
        token = request.cookies.get(LOGIN_CSRF_COOKIE, "")
        if re.fullmatch(LOGIN_CSRF_TOKEN_PATTERN, token):
            set_token = False
        else:
            token = secrets.token_urlsafe(32)
            set_token = True
        response = make_response(
            render_template(LOGIN_HTML, error=error, login_csrf_token=token),
            status,
        )
        if set_token:
            response.set_cookie(
                LOGIN_CSRF_COOKIE,
                token,
                max_age=LOGIN_CSRF_MAX_AGE,
                httponly=True,
                secure=self.app.config["SESSION_COOKIE_SECURE"],
                samesite="Strict",
                path=LOGIN_PATH,
            )
        return response

    def _login_csrf_is_valid(self):
        if not self.app.config.get("WTF_CSRF_ENABLED", True):
            return True
        submitted = request.form.get("csrf_token", "")
        stored = request.cookies.get(LOGIN_CSRF_COOKIE, "")
        if not (
            re.fullmatch(LOGIN_CSRF_TOKEN_PATTERN, submitted)
            and re.fullmatch(LOGIN_CSRF_TOKEN_PATTERN, stored)
        ):
            return False
        return hmac.compare_digest(submitted, stored)

    def login(self):
        if request.method == "POST" and not self._login_csrf_is_valid():
            # Still counted by the login POST rate-limit hook, which runs in
            # before_request before this view.
            return self._login_page(
                "The login form expired. Please try again.", status=400
            )

        error = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            user_ok = hmac.compare_digest(
                username.encode("utf-8"), str(self.app.config["USERNAME"]).encode("utf-8")
            )
            pass_ok = hmac.compare_digest(
                password.encode("utf-8"), str(self.app.config["PASSWORD"]).encode("utf-8")
            )
            client_ip = self._client_ip_for_log()
            if user_ok and pass_ok:
                return self._complete_login(client_ip)
            self.app.logger.warning("Login failed (invalid credentials) from %s", client_ip)
            error = "Invalid credentials"
        return self._login_page(error)

    def _complete_login(self, client_ip):
        try:
            self._establish_logged_in_session()
        except SessionBackendUnavailable:
            self.app.logger.exception("Session backend unavailable during login")
            error = "Authentication service temporarily unavailable. Please try again."
            return self._login_page(error, status=503)
        self.app.logger.info("Login succeeded from %s", client_ip)
        response = redirect(url_for("index"))
        response.delete_cookie(LOGIN_CSRF_COOKIE, path=LOGIN_PATH)
        return response

    def handle_csrf_error(self, error):
        """Answer a rejected form (expired session, stale page) with a usable page.

        Nothing was changed, so the operator is sent back to where they can
        retry instead of a bare HTTP 400.
        """
        if request.endpoint == "login":
            message = "The login form expired. Please try again."
            return self._login_page(message, status=400)
        if not self._csrf_session_still_valid():
            # The dashboard would bounce to /login, which drops a queued flash
            # message, so answer with the login page and the reason directly.
            message = (
                "Your session expired, so nothing was changed. "
                "Please sign in again."
            )
            return self._login_page(message, status=400)
        session["flash_error"] = (
            "The form expired or was invalid, so nothing was changed. "
            "Please try again."
        )
        return redirect(url_for("index"))

    def _csrf_session_still_valid(self):
        if not self.app.config["REQUIRE_LOGIN"]:
            return True
        try:
            return self._session_is_authenticated()
        except SessionBackendUnavailable:
            return False

    def logout(self):
        validation_error = self._validate_logout_session()
        if validation_error is not None:
            return validation_error
        try:
            self._revoke_session_token(fail_closed=True)
        except SessionBackendUnavailable:
            self.app.logger.exception(
                "Session backend unavailable during logout for user %s",
                session.get("username"),
            )
            session["flash_error"] = (
                "Could not complete logout because the authentication service "
                "is temporarily unavailable. Your session is still active; "
                "please try again."
            )
            return redirect(url_for("index"))
        session.clear()
        self.app.logger.info("Logout from %s", self._client_ip_for_log())
        return redirect(url_for("login"))

    def _validate_logout_session(self):
        try:
            if self.app.config["REQUIRE_LOGIN"] and not self._session_is_authenticated(
                fail_closed=True
            ):
                return redirect(url_for("login"))
        except SessionBackendUnavailable:
            username = session.get("username")
            self.app.logger.exception(
                "Session backend unavailable during logout validation for user %s",
                username,
            )
            error = (
                "Could not complete logout because the authentication service "
                "is temporarily unavailable. Your session is still active; "
                "please try again."
            )
            rtmps_on, _rtmps_port = self.rtmps_health()
            return render_template(
                INDEX_HTML,
                streams=[],
                api_error=None,
                flash_error=error,
                rtmps_enabled=rtmps_on,
            ), 503
        return None

    @staticmethod
    def set_security_headers(response):
        # Match templates/base.html meta referrer policy. Browsers prefer the HTTP
        # header over the meta tag; no-referrer would omit Referer on same-origin
        # form POSTs and break WTF_CSRF_SSL_STRICT on HTTPS deployments.
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        if response.content_type and (
            "text/html" in response.content_type
            or "application/json" in response.content_type
        ):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    def detect_cluster(self):
        """Return (enabled, health_or_none, detect_error_or_none)."""
        try:
            health = self.client.health()
        except Lrtmp2ApiError as exc:
            return False, None, str(exc)
        return _cluster_enabled_from_health(health), health, None

    def index(self):
        flash_error = session.pop("flash_error", None)
        try:
            streams = _normalize_streams_list(self.client.list_streams())
        except Lrtmp2ApiError as exc:
            return self._render_index_api_failure(flash_error, exc)

        cluster_on, health, detect_error = self.detect_cluster()
        rtmps_on, rtmps_port = self.rtmps_from_health(health)
        cluster_on, cluster_status_unknown, api_error = self._resolve_cluster_status(
            cluster_on,
            detect_error,
        )
        cluster_by_stream, api_error = self._load_cluster_stream_map(
            cluster_on,
            api_error,
        )
        self._decorate_streams(
            streams,
            rtmps_on,
            rtmps_port,
            cluster_on,
            cluster_by_stream,
        )
        return render_template(
            INDEX_HTML,
            streams=streams,
            api_error=api_error,
            flash_error=flash_error,
            rtmps_enabled=rtmps_on,
            cluster_enabled=cluster_on,
            cluster_status_unknown=cluster_status_unknown,
            show_cluster_nav=cluster_on or cluster_status_unknown,
        )

    def _render_index_api_failure(self, flash_error, exc):
        # Resolve cluster via health so confirmed standalone does not keep a
        # Cluster nav link. Health failure stays "unknown" (nav stays). The same
        # payload decides the RTMPS badge: /health is config-only, so a
        # streams-endpoint failure can coexist with a healthy TLS state and the
        # page must not claim RTMPS is disabled.
        cluster_on, health, detect_error = self.detect_cluster()
        cluster_status_unknown = bool(detect_error)
        rtmps_on, _rtmps_port = self.rtmps_from_health(health)
        return render_template(
            INDEX_HTML,
            streams=[],
            api_error=str(exc),
            flash_error=flash_error,
            rtmps_enabled=rtmps_on,
            cluster_enabled=cluster_on,
            cluster_status_unknown=cluster_status_unknown,
            show_cluster_nav=cluster_on or cluster_status_unknown,
        )

    def _resolve_cluster_status(self, cluster_on, detect_error):
        api_error = detect_error
        cluster_status_unknown = bool(detect_error)
        if not cluster_status_unknown:
            return cluster_on, False, api_error
        try:
            status = self.client.cluster_status()
        except Lrtmp2ApiError as exc:
            return cluster_on, True, _append_api_error(api_error, exc)
        if isinstance(status, dict) and "enabled" in status:
            return bool(status.get("enabled")), False, api_error
        return cluster_on, True, api_error

    def _load_cluster_stream_map(self, cluster_on, api_error):
        if not cluster_on:
            return {}, api_error
        try:
            entries = self.client.cluster_streams() or []
            if not isinstance(entries, list):
                raise Lrtmp2ApiError(
                    "cluster_streams failed: received an invalid response "
                    "from librtmp2-server"
                )
        except Lrtmp2ApiError as exc:
            return {}, _append_api_error(api_error, exc)
        cluster_by_stream = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            sid = entry.get("stream_id")
            if sid is None or sid == "":
                sid = entry.get("id")
            if isinstance(sid, CLUSTER_KEY_TYPES):
                # index.html joins these lists, so a mistyped scalar would raise
                # TypeError in Jinja and 500 the whole page.
                entry["subscribed_nodes"] = _as_list(entry.get("subscribed_nodes"))
                entry["standby_nodes"] = _as_list(entry.get("standby_nodes"))
                cluster_by_stream[_cluster_key(sid)] = entry
        return cluster_by_stream, api_error

    def _decorate_streams(
        self,
        streams,
        rtmps_on,
        rtmps_port,
        cluster_on,
        cluster_by_stream,
    ):
        for stream in streams:
            stream.update(self.build_urls(stream, rtmps_on, rtmps_port))
            if cluster_on:
                stream_id = stream.get("id")
                stream["cluster"] = (
                    cluster_by_stream.get(_cluster_key(stream_id), {})
                    if isinstance(stream_id, CLUSTER_KEY_TYPES)
                    else {}
                )

    def cluster_overview(self):
        flash_error = session.pop("flash_error", None)
        cluster_on, health, detect_error = self.detect_cluster()
        api_errors = [detect_error] if detect_error else []
        cluster, early_response, cluster_on = self._verify_cluster_status(
            cluster_on,
            detect_error,
            flash_error,
            api_errors,
        )
        if early_response is not None:
            return early_response
        cluster, nodes = self._load_cluster_details(
            cluster_on,
            detect_error,
            health,
            cluster,
            api_errors,
        )
        cluster_enabled = self._resolve_cluster_enabled(
            cluster,
            nodes,
            cluster_on,
            detect_error,
        )
        return render_template(
            CLUSTER_TEMPLATE,
            cluster_enabled=cluster_enabled,
            cluster=cluster,
            nodes=nodes,
            flash_error=flash_error,
            api_error="; ".join(api_errors) if api_errors else None,
        )

    def _verify_cluster_status(
        self,
        cluster_on,
        detect_error,
        flash_error,
        api_errors,
    ):
        if cluster_on or detect_error:
            return None, None, cluster_on
        try:
            status = self.client.cluster_status()
        except Lrtmp2ApiError as exc:
            response = render_template(
                CLUSTER_TEMPLATE,
                cluster_enabled=False,
                cluster=None,
                nodes=[],
                flash_error=flash_error,
                api_error=str(exc),
            )
            return None, response, cluster_on
        if isinstance(status, dict) and status.get("enabled"):
            api_errors.append(
                "Health probe reports standalone but cluster API is enabled."
            )
            return _normalize_cluster_metrics(status), None, True
        response = render_template(
            CLUSTER_TEMPLATE,
            cluster_enabled=False,
            cluster=None,
            nodes=[],
            flash_error=flash_error,
            api_error=None,
        )
        return None, response, cluster_on

    def _load_cluster_details(
        self,
        cluster_on,
        detect_error,
        health,
        cluster,
        api_errors,
    ):
        if not (cluster_on or detect_error):
            return cluster, []
        if cluster is None:
            cluster = self._load_cluster_status(health, api_errors)
        try:
            nodes = self.client.cluster_nodes() or []
            if not isinstance(nodes, list):
                raise Lrtmp2ApiError(
                    "cluster_nodes failed: received an invalid response "
                    "from librtmp2-server"
                )
            # cluster.html calls node.get(...) unguarded, so a non-object entry
            # would raise jinja2.UndefinedError and 500 the whole page. Same
            # element filter the streams/players/cluster-streams loaders apply.
            # cluster.html also builds url_for(..., node_id=node.id) targets, so
            # a node without an id is dropped instead of raising BuildError.
            nodes = [
                n
                for n in nodes
                if isinstance(n, dict) and n.get("id") is not None
            ]
            # cluster.html formats and divides these metrics, so a mistyped
            # scalar would raise TypeError in Jinja and 500 the whole page.
            for node in nodes:
                for field in ("rx_mbps", "tx_mbps", "capacity_mbps"):
                    node[field] = _as_number(node.get(field))
        except Lrtmp2ApiError as exc:
            api_errors.append(str(exc))
            nodes = []
        return cluster, nodes

    def _load_cluster_status(self, health, api_errors):
        try:
            status = self.client.cluster_status()
            if not isinstance(status, dict):
                raise Lrtmp2ApiError(
                    "cluster_status failed: received an invalid response "
                    "from librtmp2-server"
                )
        except Lrtmp2ApiError as exc:
            api_errors.append(str(exc))
            fallback = (
                (health or {}).get("cluster") if isinstance(health, dict) else None
            )
            return _normalize_cluster_metrics(fallback)
        return _normalize_cluster_metrics(status)

    @staticmethod
    def _resolve_cluster_enabled(cluster, nodes, cluster_on, detect_error):
        if isinstance(cluster, dict) and "enabled" in cluster:
            return bool(cluster.get("enabled"))
        if not cluster_on and detect_error:
            return bool(cluster) or bool(nodes)
        return cluster_on

    def _cluster_node_action(self, node_id, action):
        try:
            parsed_id = int(str(node_id), 10)
        except (TypeError, ValueError):
            session["flash_error"] = "Invalid node ID"
            return redirect(url_for("cluster_overview"))
        try:
            action_map = {
                "drain": self.client.cluster_drain_node,
                "resume": self.client.cluster_resume_node,
                "remove": self.client.cluster_remove_node,
            }
            handler = action_map.get(action)
            if handler is None:
                session["flash_error"] = "Unknown cluster action"
            else:
                handler(parsed_id)
                self.app.logger.info("Cluster node %d: %s requested", parsed_id, action)
        except Lrtmp2ApiError as exc:
            session["flash_error"] = str(exc)
        return redirect(url_for("cluster_overview"))

    def cluster_drain_node(self, node_id):
        return self._cluster_node_action(node_id, "drain")

    def cluster_resume_node(self, node_id):
        return self._cluster_node_action(node_id, "resume")

    def cluster_remove_node(self, node_id):
        return self._cluster_node_action(node_id, "remove")

    def create_stream(self):
        form = self._default_stream_form()
        if request.method != "POST":
            return render_template(CREATE_STREAM_HTML, error=None, form=form)

        values, form = self._submitted_stream_form()
        error = self._stream_form_error(values)
        if error:
            return render_template(CREATE_STREAM_HTML, error=error, form=form)

        created_id, error = self._create_stream(values)
        if created_id is not None:
            return redirect(url_for("stream_created", stream_id=created_id))
        return render_template(CREATE_STREAM_HTML, error=error, form=form)

    def _default_stream_form(self):
        return {
            "id": "",
            "name": "",
            "app": self.app.config["LRTMP2_APP"],
            "publish_key": "",
            "play_key": "",
            "stats_key": "",
        }

    def _submitted_stream_form(self):
        stream_id = (request.form.get("id") or secrets.token_hex(8)).strip()
        name = (request.form.get("name") or stream_id).strip()
        app_name = (
            request.form.get("app") or self.app.config["LRTMP2_APP"]
        ).strip()
        publish_key = _optional_form_value(request.form.get("publish_key"))
        play_key = _optional_form_value(request.form.get("play_key"))
        stats_key = _optional_form_value(request.form.get("stats_key"))
        values = {
            "stream_id": stream_id,
            "name": name,
            "app_name": app_name,
            "publish_key": publish_key,
            "play_key": play_key,
            "stats_key": stats_key,
        }
        form = {
            "id": request.form.get("id", "").strip(),
            "name": request.form.get("name", "").strip(),
            "app": app_name,
            "publish_key": publish_key or "",
            "play_key": play_key or "",
            "stats_key": stats_key or "",
        }
        return values, form

    @staticmethod
    def _stream_form_error(values):
        if not _is_valid_stream_id(values["stream_id"]):
            return (
                "Stream ID must be 1-63 characters and use only letters, "
                "numbers, dots, underscores, or hyphens."
            )
        if not _is_valid_app_name(values["app_name"]):
            return (
                "RTMP app must be 1-63 characters and use only letters, "
                "numbers, dots, underscores, or hyphens."
            )
        if not _is_valid_display_name(values["name"]):
            return (
                "Name must be 1-128 characters and must not contain "
                "control characters."
            )
        return _validate_optional_access_keys(
            values["publish_key"],
            values["play_key"],
            values["stats_key"],
        )

    def _create_stream(self, values):
        try:
            result = self.client.create_stream(
                values["stream_id"],
                values["name"],
                values["app_name"],
                publish_key=values["publish_key"],
                play_key=values["play_key"],
                stats_key=values["stats_key"],
            )
        except Lrtmp2ApiError as exc:
            return None, str(exc)
        created_id = result.get("id") if isinstance(result, dict) else None
        if not _is_usable_id(created_id) or created_id == "":
            self.app.logger.warning("Create stream: server returned an invalid response")
            return None, "Server returned an invalid create-stream response."
        self.app.logger.info("Stream created (stream_tag=%s)", self._stream_tag(str(created_id)))
        return created_id, None

    def stream_created(self):
        stream_id = request.args.get("stream_id", "")
        if not _is_valid_stream_id(stream_id):
            return redirect(url_for("index"))
        try:
            streams = _normalize_streams_list(self.client.list_streams())
        except Lrtmp2ApiError as exc:
            session["flash_error"] = str(exc)
            return redirect(url_for("index"))
        stream = next(
            (
                item
                for item in streams
                if _stream_id_matches(item.get("id"), stream_id)
            ),
            None,
        )
        if not stream:
            session["flash_error"] = (
                f"Stream '{stream_id}' was created but is not listed yet. "
                "Check the overview."
            )
            return redirect(url_for("index"))
        rtmps_on, rtmps_port = self.rtmps_health()
        stream = dict(stream, **self.build_urls(stream, rtmps_on, rtmps_port))
        return render_template("stream_created.html", stream=stream)

    def add_player(self, stream_id):
        if not _is_valid_stream_id(stream_id):
            session["flash_error"] = ERR_INVALID_STREAM_ID
            return redirect(url_for("index"))
        name = (request.form.get("name") or "").strip() or None
        play_key = _optional_form_value(request.form.get("play_key"))
        error = self._player_form_error(name, play_key)
        if error:
            session["flash_error"] = error
            return redirect(url_for("index"))
        try:
            self.client.create_player(stream_id, name=name, play_key=play_key)
            self.app.logger.info("Player added (stream_tag=%s)", self._stream_tag(stream_id))
        except Lrtmp2ApiError as exc:
            session["flash_error"] = str(exc)
        return redirect(url_for("index"))

    @staticmethod
    def _player_form_error(name, play_key):
        if name is not None and not _is_valid_display_name(name):
            return "Name must be 1-128 characters and must not contain control characters."
        if play_key is not None and not _is_valid_access_key(play_key):
            return f"play_key: {ACCESS_KEY_HELP}"
        return None

    def delete_player(self, stream_id, player_id):
        if not _is_valid_stream_id(stream_id):
            session["flash_error"] = ERR_INVALID_STREAM_ID
            return redirect(url_for("index"))
        if not _is_valid_viewer_id(player_id):
            session["flash_error"] = "Invalid player ID"
            return redirect(url_for("index"))
        try:
            self.client.delete_player(stream_id, player_id)
            self.app.logger.info("Player deleted (stream_tag=%s)", self._stream_tag(stream_id))
        except Lrtmp2ApiError as exc:
            session["flash_error"] = str(exc)
        return redirect(url_for("index"))

    def delete_stream(self, stream_id):
        if not _is_valid_stream_id(stream_id):
            session["flash_error"] = ERR_INVALID_STREAM_ID
            return redirect(url_for("index"))
        try:
            if not _stream_delete_drain_slots.acquire(blocking=False):
                session["flash_error"] = (
                    "Too many stream deletions are already in progress. "
                    "Please wait and try again."
                )
                return redirect(url_for("index"))
            try:
                self.client.delete_stream(stream_id)
                self.app.logger.info("Stream deleted (stream_tag=%s)", self._stream_tag(stream_id))
            finally:
                _stream_delete_drain_slots.release()
        except Lrtmp2ApiError as exc:
            self._handle_delete_stream_error(stream_id, exc)
        return redirect(url_for("index"))

    def _stream_tag(self, stream_id):
        # Log a keyed correlation tag instead of the raw user-controlled
        # stream_id (SonarCloud pythonsecurity:S5145).
        return hmac.new(
            self.app.config["SECRET_KEY"].encode(),
            stream_id.encode(),
            hashlib.sha256,
        ).hexdigest()[:12]

    def _handle_delete_stream_error(self, stream_id, exc):
        self.app.logger.warning(
            "Delete stream failed (stream_tag=%s): %s",
            self._stream_tag(stream_id),
            exc,
        )
        session["flash_error"] = str(exc)

    def stream_stats(self, stream_id):
        if not _is_valid_stream_id(stream_id):
            return jsonify({"error": ERR_INVALID_STREAM_ID}), 400
        try:
            return jsonify(self.client.stream_stats_by_id(stream_id))
        except Lrtmp2RateLimitError as exc:
            # Surface the upstream budget instead of masking it as a 502: the
            # dashboard's stats poller backs off on 429 and keeps the last
            # good values on screen.
            response = jsonify({"error": "Stats temporarily rate limited"})
            response.status_code = 429
            if exc.retry_after:
                response.headers["Retry-After"] = exc.retry_after
            return response
        except Lrtmp2ApiError:
            return jsonify({"error": "Failed to fetch stats"}), 502

    def _add_protected_rule(self, rule, endpoint, view_func, methods):
        self.app.add_url_rule(
            rule,
            endpoint=endpoint,
            view_func=self.login_required(view_func),
            methods=methods,
        )

    def _register_routes(self):
        self.app.add_url_rule(
            LOGIN_PATH,
            endpoint="login",
            view_func=self.login,
            methods=["GET", "POST"],
        )
        self.app.add_url_rule(
            "/logout",
            endpoint="logout",
            view_func=self.logout,
            methods=["POST"],
        )
        self._add_protected_rule("/", "index", self.index, ["GET"])
        self._add_protected_rule(
            "/cluster",
            "cluster_overview",
            self.cluster_overview,
            ["GET"],
        )
        self._add_protected_rule(
            "/cluster/nodes/<node_id>/drain",
            "cluster_drain_node",
            self.cluster_drain_node,
            ["POST"],
        )
        self._add_protected_rule(
            "/cluster/nodes/<node_id>/resume",
            "cluster_resume_node",
            self.cluster_resume_node,
            ["POST"],
        )
        self._add_protected_rule(
            "/cluster/nodes/<node_id>/remove",
            "cluster_remove_node",
            self.cluster_remove_node,
            ["POST"],
        )
        self._add_protected_rule(
            "/streams/new",
            "create_stream",
            self.create_stream,
            ["GET", "POST"],
        )
        self._add_protected_rule(
            "/streams/created",
            "stream_created",
            self.stream_created,
            ["GET"],
        )
        self._add_protected_rule(
            "/streams/<stream_id>/players/new",
            "add_player",
            self.add_player,
            ["POST"],
        )
        self._add_protected_rule(
            "/streams/<stream_id>/players/<player_id>/delete",
            "delete_player",
            self.delete_player,
            ["POST"],
        )
        self._add_protected_rule(
            "/streams/<stream_id>/delete",
            "delete_stream",
            self.delete_stream,
            ["POST"],
        )

        stats_view = self.login_required(self.stream_stats)
        stats_view = self.limiter.exempt(flags=ExemptionScope.DEFAULT)(stats_view)
        self.app.add_url_rule(
            "/streams/<stream_id>/stats.json",
            endpoint="stream_stats",
            view_func=stats_view,
            methods=["GET"],
        )


def create_app():
    require_shared_ratelimit_storage()
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config["MAX_CONTENT_LENGTH"] = 64 * 1024
    _configure_logging(app)
    app.logger.info(
        "librtmp2-server-panel starting: API %s, login %s, log level %s",
        _api_url_for_log(app.config["LRTMP2_API_URL"]),
        "required" if app.config["REQUIRE_LOGIN"] else "DISABLED",
        app.config["LOG_LEVEL"],
    )
    _configure_proxy(app)
    _configure_security_defaults(app)
    # index.html skips the forms whose upstream id cannot fill a URL rule.
    app.jinja_env.globals["is_usable_id"] = _is_usable_id
    app.jinja_env.filters["display_key"] = (
        shorten_key
        if app.config["KEY_DISPLAY"] == "short"
        else lambda text, _key: text
    )
    runtime = _PanelRuntime(app)
    runtime._register_login_rate_limit()
    csrf = CSRFProtect(app)
    runtime.register_post_csrf()
    # The login form uses a double-submit cookie (see `_login_page`); exempt
    # only that view, every other form keeps Flask-WTF session CSRF.
    app.view_functions["login"] = csrf.exempt(app.view_functions["login"])  # NOSONAR - double-submit token is validated in `_login_csrf_is_valid`
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
