import ipaddress
import os
import re
import sys
from datetime import timedelta

from session_store import shared_session_store_supported

_INSECURE_DEFAULTS = frozenset(
    {
        "change-me-to-a-random-value",
        "dev-insecure-secret-key",
        "change-me-to-a-secure-token",
        "password",
        "your-api-token",
        "change-me-strong-password",
        "generate-with-python3-secrets-token-hex-32",
        "<generate-with-python3-secrets-token-hex-32>",
        "<generate-strong-password>",
        "<generate-with-openssl-rand-hex-32>",
    }
)
_MIN_SECRET_KEY_LEN = 32
_REQUIRE_LOGIN_TRUE = frozenset({"1", "true", "yes", "on"})
_REQUIRE_LOGIN_FALSE = frozenset({"0", "false", "no", "off"})

MIN_PASSWORD_LEN = 12
RATELIMIT_MEMORY_URI = "memory://"


def _bool(value, default=False):
    if value is None:
        return default
    stripped = str(value).strip()
    if not stripped:
        return default
    return stripped.lower() in _REQUIRE_LOGIN_TRUE


def _parse_require_login(value, default=True):
    """Parse REQUIRE_LOGIN; blank/unset uses default (True).

    Returns None when the value is set but not a recognized true/false token so
    startup validation can fail closed instead of silently disabling login.
    """
    if value is None:
        return default
    stripped = str(value).strip()
    if not stripped:
        return default
    lower = stripped.lower()
    if lower in _REQUIRE_LOGIN_TRUE:
        return True
    if lower in _REQUIRE_LOGIN_FALSE:
        return False
    return None


def _is_insecure_secret(value, *, min_length=0):
    """Reject missing, blank, known-default, or .env.example placeholder values."""
    if value is None:
        return True
    stripped = str(value).strip()
    if not stripped:
        return True
    if min_length and len(stripped) < min_length:
        return True
    if stripped.lower() in _INSECURE_DEFAULTS:
        return True
    return stripped.startswith("<") and stripped.endswith(">")


def _is_weak_panel_password(value):
    """Reject short or otherwise weak panel passwords when login is required."""
    if _is_insecure_secret(value):
        return True
    return len(str(value).strip()) < MIN_PASSWORD_LEN


def _parse_optional_bool(value):
    """Parse explicit true/false tokens; return None when unrecognized."""
    if value is None:
        return None
    stripped = str(value).strip()
    if not stripped:
        return None
    lower = stripped.lower()
    if lower in _REQUIRE_LOGIN_TRUE:
        return True
    if lower in _REQUIRE_LOGIN_FALSE:
        return False
    return None


_MIN_TRUSTED_PROXY_PREFIXLEN = {
    4: 2,  # reject /0 and /1 (split catch-alls that cover all of IPv4)
    6: 2,  # reject ::/0 and ::/1 (split catch-alls that cover all of IPv6)
}
_V4_MAPPED_PROXY_NETWORK = ipaddress.ip_network("::ffff:0:0/96")


def _is_v4_mapped_proxy_network(network):
    """Return True for IPv6 ranges inside the IPv4-mapped ``::ffff:0:0/96``."""
    return network.version == 6 and network.subnet_of(_V4_MAPPED_PROXY_NETWORK)


def _proxy_network_v4_equivalent(network):
    """Map a v4-mapped IPv6 range to its IPv4 equivalent."""
    return ipaddress.ip_network(
        f"{ipaddress.IPv4Address(int(network.network_address) & 0xFFFFFFFF)}"
        f"/{network.prefixlen - _V4_MAPPED_PROXY_NETWORK.prefixlen}",
        strict=False,
    )


def _contains_v4_mapped_proxy_network(network):
    """Return True for IPv6 ranges that cover the whole ``::ffff:0:0/96``."""
    return network.version == 6 and network.supernet_of(_V4_MAPPED_PROXY_NETWORK)


def _is_overly_broad_proxy_network(network):
    """Return True for CIDR ranges broad enough to trust arbitrary clients."""
    min_prefix = _MIN_TRUSTED_PROXY_PREFIXLEN.get(network.version)
    if min_prefix is None:
        return False
    if _is_v4_mapped_proxy_network(network):
        # ``::ffff:0:0/96`` is every IPv4 client on a dual-stack bind, so its
        # subnets are only as specific as their IPv4 prefix length.
        return network.prefixlen - _V4_MAPPED_PROXY_NETWORK.prefixlen < min_prefix
    if _contains_v4_mapped_proxy_network(network):
        # A range containing the whole v4-mapped /96 covers every IPv4 client
        # on a dual-stack bind, however specific its own prefix length looks.
        return True
    return network.prefixlen < min_prefix


def _proxy_networks_cover_entire_address_space(networks):
    """Return True when the configured union covers all of IPv4 or all of IPv6."""
    if any(_contains_v4_mapped_proxy_network(network) for network in networks):
        # Covering ``::ffff:0:0/96`` is covering every IPv4 client on a
        # dual-stack bind, which is the whole IPv4 address space.
        return True
    normalized = [
        _proxy_network_v4_equivalent(network)
        if _is_v4_mapped_proxy_network(network)
        else network
        for network in networks
    ]
    for version in (4, 6):
        same_version = [network for network in normalized if network.version == version]
        if not same_version:
            continue
        if any(
            network.prefixlen == 0
            for network in ipaddress.collapse_addresses(same_version)
        ):
            return True
    return False


def _parse_trusted_proxy_entry(entry):
    """Parse and validate one TRUSTED_PROXY_IPS entry."""
    try:
        if "/" in entry:
            network = ipaddress.ip_network(entry, strict=False)
        else:
            parsed = ipaddress.ip_address(entry)
            prefix = 128 if parsed.version == 6 else 32
            network = ipaddress.ip_network(f"{parsed}/{prefix}", strict=False)
    except ValueError:
        _emit_config_error(
            "TRUSTED_PROXY_IPS contains an invalid IP address or CIDR range."
        )
        sys.exit(1)

    if _is_overly_broad_proxy_network(network):
        _emit_config_error(
            "TRUSTED_PROXY_IPS must list specific proxy IPs or CIDR ranges, "
            "not catch-all networks such as 0.0.0.0/0, 0.0.0.0/1, or ::/0. "
            "Overly broad ranges treat every direct client as a trusted proxy "
            "and allow X-Forwarded-For spoofing to bypass per-IP rate limits."
        )
        sys.exit(1)
    return network


def _validate_trusted_proxy_union(networks):
    """Reject trusted proxy networks whose union covers an entire IP version."""
    if not _proxy_networks_cover_entire_address_space(networks):
        return
    _emit_config_error(
        "TRUSTED_PROXY_IPS must not collectively cover the entire IPv4 or IPv6 "
        "address space. Trusting every direct client allows X-Forwarded-For "
        "spoofing to bypass per-IP rate limits."
    )
    sys.exit(1)


def _parse_trusted_proxy_networks(value):
    """Parse TRUSTED_PROXY_IPS into ip_network objects (IPs or CIDR ranges)."""
    if value is None:
        return []
    entries = (token.strip() for token in str(value).split(","))
    networks = [_parse_trusted_proxy_entry(entry) for entry in entries if entry]
    _validate_trusted_proxy_union(networks)
    return networks


def _v4_mapped_address_candidate(parsed):
    """Return the ``::ffff:a.b.c.d`` form of an IPv4 address."""
    return ipaddress.IPv6Address(f"::ffff:{parsed}")


def _trusted_proxy_address_candidates(parsed):
    """Return every address form a peer address may be reported as.

    A dual-stack listener reports IPv4 peers as ``::ffff:a.b.c.d`` while
    ``TRUSTED_PROXY_IPS`` usually holds plain IPv4 ranges, so both forms of the
    same peer have to be tested against the configured networks.

    The second slot is ``None`` when the address has no second form, so callers
    can always unpack a 2-tuple.
    """
    if isinstance(parsed, ipaddress.IPv6Address):
        return (parsed, parsed.ipv4_mapped)
    return (parsed, _v4_mapped_address_candidate(parsed))


def _trusted_proxy_network_candidates(network):
    """Return a v4-mapped proxy range together with its IPv4 equivalent.

    The second slot is ``None`` when the network has no second form, so callers
    can always unpack a 2-tuple.
    """
    if _is_v4_mapped_proxy_network(network):
        return (network, _proxy_network_v4_equivalent(network))
    return (network, None)


def _trusted_proxy_candidates_match(candidate, network_candidate):
    """Return True when a concrete address candidate falls in a network."""
    if candidate is None or network_candidate is None:
        return False
    return (
        candidate.version == network_candidate.version
        and candidate in network_candidate
    )


def ip_in_trusted_proxy_networks(address, networks):
    """Return True when address belongs to a configured trusted proxy network.

    ``ipaddress`` refuses to compare an ``IPv6Address`` with an ``IPv4Network``,
    so a peer reported by a dual-stack listener as ``::ffff:a.b.c.d`` would
    never match a plain IPv4 ``TRUSTED_PROXY_IPS`` entry. Both sides are
    therefore normalised to their IPv4 and v4-mapped IPv6 forms before
    membership is tested.
    """
    if not address or not networks:
        return False
    try:
        parsed = ipaddress.ip_address(str(address).strip())
    except ValueError:
        return False
    candidates = _trusted_proxy_address_candidates(parsed)
    return any(
        _trusted_proxy_candidates_match(candidate, network_candidate)
        for network in networks
        for network_candidate in _trusted_proxy_network_candidates(network)
        for candidate in candidates
    )


def _appended_client_ip(xff_header, proxy_client_ip):
    """Return a client IP the trusted proxy chain appended.

    ``proxy_client_ip`` is the value of the explicitly configured
    ``TRUSTED_PROXY_CLIENT_IP_HEADER`` (normally overwritten by the edge); the
    last ``X-Forwarded-For`` entry is the one appended by the proxy closest to
    us. The spoofable entries to their left are never used, so an over-counted
    ``TRUSTED_PROXY_COUNT`` cannot select a client-written value.
    """
    candidates = []
    if proxy_client_ip:
        candidates.append(proxy_client_ip)
    if xff_header:
        candidates.append(xff_header.split(",")[-1])
    for value in candidates:
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            continue
    return ""


def client_ip_for_rate_limit(
    *,
    direct_addr,
    forwarded_addr,
    trusted_proxy_count,
    trusted_networks,
    xff_header="",
    proxy_client_ip="",
):
    """Choose the client IP bucket for rate limiting.

    When forwarded headers are trusted only from known proxy IPs, direct clients
    cannot pick arbitrary X-Forwarded-For values to bypass per-IP limits. A
    trusted proxy's forwarded value is only used when it is one the proxy
    appended (the explicitly configured client-IP header, or the last XFF
    entry); the position selected by ``TRUSTED_PROXY_COUNT`` is not used
    because an over-counted hop number would let the client supply it. With
    several proxies choose ``TRUSTED_PROXY_CLIENT_IP_HEADER`` at the edge so
    the bucket still identifies the client.
    """
    if not trusted_proxy_count:
        return forwarded_addr
    if not direct_addr:
        # The direct peer is the only address we can verify against the
        # trusted-proxy allowlist. If the WSGI environment did not provide it,
        # fail closed instead of honoring a possibly spoofed forwarded header:
        # bucket all such requests together so they cannot rotate identities.
        return "unknown"
    if ip_in_trusted_proxy_networks(direct_addr, trusted_networks):
        return _appended_client_ip(xff_header, proxy_client_ip) or direct_addr
    return direct_addr


def _session_cookie_secure_default():
    """Auto-detect from the panel's own public URL only — the API/stats URLs
    say nothing about whether the panel itself is served over HTTPS, and an
    explicit SESSION_COOKIE_SECURE always takes precedence over detection.
    """
    explicit = os.environ.get("SESSION_COOKIE_SECURE")
    if explicit is not None and explicit.strip() != "":
        parsed = _parse_optional_bool(explicit)
        if parsed is None:
            _emit_config_error(
                "SESSION_COOKIE_SECURE has an unrecognized value. "
                "Use True/False (or 1/0, yes/no, on/off)."
            )
            sys.exit(1)
        return parsed
    public_url = os.environ.get("PANEL_PUBLIC_URL", "").strip().lower()
    if public_url.startswith("https://"):
        return True
    if public_url.startswith("http://"):  # NOSONAR python:S5332 -- scheme check, not a network call
        return False
    trusted_proxy_count = _parse_positive_int(
        os.environ.get("TRUSTED_PROXY_COUNT"),
        default=0,
        min_value=0,
        max_value=10,
        name="TRUSTED_PROXY_COUNT",
    )
    if trusted_proxy_count > 0:
        return True
    # Neither an explicit public URL nor a trusted proxy: fail closed. An
    # operator who deliberately serves the panel over plain HTTP (local
    # quickstart, a test client) must opt in explicitly; otherwise the admin
    # session cookie would travel without Secure by default.
    allow_insecure = _parse_optional_bool(
        os.environ.get("PANEL_ALLOW_INSECURE_HTTP", "")
    )
    return allow_insecure is not True


def _parse_positive_int(value, default, *, min_value=1, max_value=10_000, name="value"):
    if value is None:
        return default
    stripped = str(value).strip()
    if not stripped:
        return default
    try:
        parsed = int(stripped)
    except ValueError:
        _emit_config_error(f"{name} must be an integer between {min_value} and {max_value}.")
        sys.exit(1)
    if not min_value <= parsed <= max_value:
        _emit_config_error(f"{name} must be between {min_value} and {max_value}.")
        sys.exit(1)
    return parsed


def _emit_config_error(message: str) -> None:
    """Emit a startup config error without interpolating sensitive env values."""
    sys.stderr.write("CONFIG ERROR: ")
    sys.stderr.write(message)
    sys.stderr.write("\n")


def _emit_config_warning(message: str) -> None:
    """Emit a startup config warning without interpolating sensitive env values."""
    sys.stderr.write("CONFIG WARNING: ")
    sys.stderr.write(message)
    sys.stderr.write("\n")

def _gunicorn_worker_count():
    """Return how many workers Gunicorn runs, or 1 outside Gunicorn.

    Gunicorn imports the application from its worker, or from its arbiter with
    ``--preload``. Both hold the loaded settings, so every way to configure the
    count (command line, GUNICORN_CMD_ARGS, WEB_CONCURRENCY, config file) is
    already applied there.
    """
    owners = tuple(
        getattr(module, name)
        for module, name in (
            (sys.modules.get("gunicorn.arbiter"), "Arbiter"),
            (sys.modules.get("gunicorn.workers.base"), "Worker"),
        )
        if module is not None
    )
    frame = sys._getframe()
    while owners and frame is not None:
        owner = frame.f_locals.get("self")
        if isinstance(owner, owners):
            return owner.cfg.workers
        frame = frame.f_back
    return 1


def _ratelimit_storage_error():
    """Return a startup error when the limiter URI cannot share panel sessions."""
    ratelimit_uri = (
        os.environ.get("RATELIMIT_STORAGE_URI", RATELIMIT_MEMORY_URI).strip()
        or RATELIMIT_MEMORY_URI
    )
    if _gunicorn_worker_count() <= 1 or shared_session_store_supported(ratelimit_uri):
        return None
    if ratelimit_uri == RATELIMIT_MEMORY_URI:
        return (
            f"RATELIMIT_STORAGE_URI={RATELIMIT_MEMORY_URI} is per worker process and "
            "bypasses login rate limits with multiple Gunicorn workers. Set a shared "
            "backend (e.g. redis://redis:6379/0) or run with a single worker."
        )
    return (
        "RATELIMIT_STORAGE_URI cannot back shared panel sessions across "
        "multiple Gunicorn workers. Use redis://, rediss://, or redis+unix://. "
        "Schemes such as redis+cluster:// and redis+sentinel:// are supported "
        "by the rate limiter only; the panel would otherwise fall back to "
        "per-worker in-memory sessions, breaking logout and session rotation."
    )


def require_shared_ratelimit_storage():
    """Stop the start when several workers would not share their storage.

    The application checks this again: a Gunicorn config file may import this
    module before the number of workers is known.
    """
    error = _ratelimit_storage_error()
    if error:
        _emit_config_error(error)
        sys.exit(1)


def _validate_config():
    """Fail fast on insecure or missing configuration at startup."""
    had_error = False

    if _is_insecure_secret(os.environ.get("SECRET_KEY"), min_length=_MIN_SECRET_KEY_LEN):
        _emit_config_error(
            "SECRET_KEY is not set, is shorter than 32 characters, or uses an "
            "insecure default. Generate one with: python3 -c 'import secrets; "
            "print(secrets.token_hex(32))'"
        )
        had_error = True

    require_login = _parse_require_login(os.environ.get("REQUIRE_LOGIN"), True)
    if require_login is None:
        _emit_config_error(
            "REQUIRE_LOGIN has an unrecognized value. "
            "Use True/False (or 1/0, yes/no, on/off)."
        )
        had_error = True
    elif require_login and _is_weak_panel_password(os.environ.get("PASSWORD")):
        _emit_config_error(
            "PASSWORD is not set, uses an insecure default, or is shorter than "
            "12 characters while REQUIRE_LOGIN=True. Set a strong password."
        )
        had_error = True
    elif not require_login and not _bool(os.environ.get("ALLOW_INSECURE_NO_LOGIN"), False):
        _emit_config_error(
            "REQUIRE_LOGIN=False exposes the full admin panel without authentication. "
            "Set ALLOW_INSECURE_NO_LOGIN=1 to acknowledge this risk."
        )
        had_error = True

    ratelimit_error = _ratelimit_storage_error()
    if ratelimit_error:
        _emit_config_error(ratelimit_error)
        had_error = True

    token = os.environ.get("LRTMP2_API_TOKEN")
    if _is_insecure_secret(token):
        _emit_config_error(
            "LRTMP2_API_TOKEN is not set or uses the placeholder. "
            "Set the same token in librtmp2-server and panel (via LRTMP2_API_TOKEN env "
            "or the value stored in the server's SQLite database)."
        )
        had_error = True
    elif len(token.strip()) < _MIN_SECRET_KEY_LEN:
        message = (
            "LRTMP2_API_TOKEN is shorter than 32 characters. Rotate it to a strong "
            "token; set PANEL_STRICT_API_TOKEN=1 to reject short tokens at startup."
        )
        if _bool(os.environ.get("PANEL_STRICT_API_TOKEN"), False):
            _emit_config_error(message)
            had_error = True
        else:
            _emit_config_warning(message)

    trusted_proxy_count = _parse_positive_int(
        os.environ.get("TRUSTED_PROXY_COUNT"),
        default=0,
        min_value=0,
        max_value=10,
        name="TRUSTED_PROXY_COUNT",
    )
    trusted_proxy_networks = _parse_trusted_proxy_networks(
        os.environ.get("TRUSTED_PROXY_IPS")
    )
    if trusted_proxy_count > 0 and not trusted_proxy_networks:
        _emit_config_error(
            "TRUSTED_PROXY_COUNT is enabled but TRUSTED_PROXY_IPS is not set. "
            "List the proxy IP addresses or CIDR ranges that may append "
            "X-Forwarded-* headers (for example TRUSTED_PROXY_IPS=172.18.0.0/16) "
            "so direct clients cannot spoof forwarded headers to bypass rate limits."
        )
        had_error = True

    if had_error:
        sys.exit(1)


# Validate on import — before the app can start with bad config.
_validate_config()


_LOG_LEVEL_NAMES = {
    # Same numeric scale as librtmp2-server's LOG_LEVEL.
    "0": "ERROR",
    "1": "WARNING",
    "2": "INFO",
    "3": "DEBUG",
    "ERROR": "ERROR",
    "WARN": "WARNING",
    "WARNING": "WARNING",
    "INFO": "INFO",
    "DEBUG": "DEBUG",
}


def _parse_log_level(raw):
    """Parse LOG_LEVEL (0-3 like librtmp2-server, or a level name).

    Returns ``(level_name, valid)``; blank/unset or unknown values fall back
    to INFO so a typo never stops the panel from starting.
    """
    if raw is None or not raw.strip():
        return "INFO", True
    name = _LOG_LEVEL_NAMES.get(raw.strip().upper())
    if name is None:
        return "INFO", False
    return name, True


_IP_PREFIXES = {
    # LOG_IP value: prefix length kept of an IPv4 and of an IPv6 address
    "full": None,
    "24": (24, 48),
    "16": (16, 32),
}
_KEY_DISPLAY_VALUES = ("full", "short")


def _parse_choice(name, choices, default):
    """Return the setting ``name``, which must be one of ``choices``."""
    value = os.environ.get(name, "").strip().lower().removeprefix("/")
    if not value:
        return default
    if value not in choices:
        _emit_config_error(f"{name} must be one of: {', '.join(choices)}.")
        sys.exit(1)
    return value


def shorten_ip(address, prefixes):
    """Zero the host part of ``address``; loopback stays readable."""
    address = getattr(address, "ipv4_mapped", None) or address
    if prefixes is None or address.is_loopback:
        return address
    prefix = prefixes[0] if address.version == 4 else prefixes[1]
    return ipaddress.ip_network((address, prefix), strict=False).network_address


def shorten_key(text, key):
    """Replace ``key`` within ``text`` by its first eight and last four characters."""
    if not key:
        return text
    key = str(key)
    return str(text).replace(key, f"{key[:8]}…{key[-4:]}")


class Config:
    SECRET_KEY = os.environ["SECRET_KEY"]
    LOG_LEVEL, LOG_LEVEL_VALID = _parse_log_level(os.environ.get("LOG_LEVEL"))

    # Data protection: PRIVACY_MODE shortens IP addresses in the log and keys on
    # the pages. LOG_IP and KEY_DISPLAY set each of the two on its own.
    PRIVACY_MODE = _bool(os.environ.get("PRIVACY_MODE"), False)
    LOG_IP_PREFIXES = _IP_PREFIXES[
        _parse_choice("LOG_IP", _IP_PREFIXES, "24" if PRIVACY_MODE else "full")
    ]
    KEY_DISPLAY = _parse_choice(
        "KEY_DISPLAY", _KEY_DISPLAY_VALUES, "short" if PRIVACY_MODE else "full"
    )

    REQUIRE_LOGIN = _parse_require_login(os.environ.get("REQUIRE_LOGIN"), True)
    USERNAME = os.environ.get("USERNAME", "admin")
    PASSWORD = os.environ.get("PASSWORD", "")
    SESSION_LIFETIME = timedelta(hours=8)

    LRTMP2_API_URL = os.environ.get("LRTMP2_API_URL", "http://localhost:8080").rstrip("/")
    # Browser-reachable HTTP API base URL for copied stats links (defaults to LRTMP2_API_URL).
    LRTMP2_STATS_URL = os.environ.get("LRTMP2_STATS_URL", LRTMP2_API_URL).rstrip("/")
    LRTMP2_API_TOKEN = os.environ["LRTMP2_API_TOKEN"]

    LRTMP2_DOMAIN = os.environ.get("LRTMP2_DOMAIN", "localhost")
    LRTMP2_RTMP_PORT = os.environ.get("LRTMP2_RTMP_PORT", "1935")
    # Publicly-reachable RTMPS port. Only used when librtmp2-server reports
    # RTMPS as enabled (via /api/v1/health) — kept separate from RTMP_PORT
    # since RTMPS is a second listener, not a mode switch on the same port.
    LRTMP2_RTMPS_PORT = os.environ.get("LRTMP2_RTMPS_PORT", "1936")
    LRTMP2_APP = os.environ.get("LRTMP2_APP", "live")

    # Enable Secure cookies automatically when public URLs use HTTPS.
    SESSION_COOKIE_SECURE = _session_cookie_secure_default()

    # Number of trusted reverse proxies in front of the panel. Zero keeps
    # X-Forwarded-For/X-Forwarded-Proto ignored so direct clients cannot spoof
    # their source IP or scheme. Configure the exact hop count when the panel is
    # reachable only through a trusted proxy chain.
    TRUSTED_PROXY_COUNT = _parse_positive_int(
        os.environ.get("TRUSTED_PROXY_COUNT"),
        default=0,
        min_value=0,
        max_value=10,
        name="TRUSTED_PROXY_COUNT",
    )
    TRUSTED_PROXY_NETWORKS = _parse_trusted_proxy_networks(
        os.environ.get("TRUSTED_PROXY_IPS")
    )
    # Optional header the edge proxy overwrites with the client address (for
    # example X-Real-IP). Only used when explicitly configured: an unconfigured
    # header may be passed through from the client, which would let it choose
    # its own rate-limit bucket.
    TRUSTED_PROXY_CLIENT_IP_HEADER = os.environ.get(
        "TRUSTED_PROXY_CLIENT_IP_HEADER", ""
    ).strip()
    if TRUSTED_PROXY_CLIENT_IP_HEADER:
        if TRUSTED_PROXY_COUNT == 0:
            _emit_config_error(
                "TRUSTED_PROXY_CLIENT_IP_HEADER requires TRUSTED_PROXY_COUNT > 0."
            )
            sys.exit(1)
        if re.fullmatch(r"[A-Za-z0-9-]+", TRUSTED_PROXY_CLIENT_IP_HEADER) is None:
            _emit_config_error(
                "TRUSTED_PROXY_CLIENT_IP_HEADER must be a header name."
            )
            sys.exit(1)

    # Shared limiter backend for multi-worker deployments (e.g. redis://redis:6379/0).
    # Normalize the same way the worker-count gate does: a blank/whitespace value
    # from the process environment must become memory:// instead of reaching
    # Flask-Limiter as an unparsable scheme and crashing create_app().
    RATELIMIT_STORAGE_URI = (
        os.environ.get("RATELIMIT_STORAGE_URI", "").strip() or RATELIMIT_MEMORY_URI
    )

    # Live stats polling limits for /streams/<id>/stats.json (Flask-Limiter).
    STATS_RATE_LIMIT_PER_IP = _parse_positive_int(
        os.environ.get("STATS_RATE_LIMIT_PER_IP"),
        default=600,
        min_value=60,
        max_value=10_000,
        name="STATS_RATE_LIMIT_PER_IP",
    )
    STATS_RATE_LIMIT_PER_STREAM = _parse_positive_int(
        os.environ.get("STATS_RATE_LIMIT_PER_STREAM"),
        default=25,
        min_value=5,
        max_value=1_000,
        name="STATS_RATE_LIMIT_PER_STREAM",
    )