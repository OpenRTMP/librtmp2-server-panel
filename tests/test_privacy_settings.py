"""LOG_IP, KEY_DISPLAY and PRIVACY_MODE."""

import importlib
import ipaddress
import re

import pytest

KEY = "live_0123456789abcdef0123456789abcdef"


@pytest.fixture
def load_config(monkeypatch, config_module):
    def load(**env):
        for name in ("LOG_IP", "KEY_DISPLAY", "PRIVACY_MODE"):
            monkeypatch.delenv(name, raising=False)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return importlib.reload(config_module).Config

    return load


@pytest.mark.parametrize(
    ("env", "prefixes", "key_display"),
    [
        ({}, None, "full"),
        ({"LOG_IP": "24"}, (24, 48), "full"),
        ({"LOG_IP": "/16", "KEY_DISPLAY": "Short"}, (16, 32), "short"),
        ({"PRIVACY_MODE": "1"}, (24, 48), "short"),
        ({"PRIVACY_MODE": "1", "LOG_IP": "full"}, None, "short"),
        ({"PRIVACY_MODE": "1", "KEY_DISPLAY": "full"}, (24, 48), "full"),
    ],
)
def test_settings(load_config, env, prefixes, key_display):
    config = load_config(**env)
    assert config.LOG_IP_PREFIXES == prefixes
    assert config.KEY_DISPLAY == key_display


@pytest.mark.parametrize("env", [{"LOG_IP": "8"}, {"KEY_DISPLAY": "hidden"}])
def test_unknown_values_stop_the_start(load_config, env):
    with pytest.raises(SystemExit):
        load_config(**env)


@pytest.mark.parametrize(
    ("address", "full", "net24", "net16"),
    [
        ("100.100.100.6", "100.100.100.6", "100.100.100.0", "100.100.0.0"),
        ("::ffff:100.100.100.6", "100.100.100.6", "100.100.100.0", "100.100.0.0"),
        ("2001:db8:1:2::9", "2001:db8:1:2::9", "2001:db8:1::", "2001:db8::"),
        ("127.0.0.1", "127.0.0.1", "127.0.0.1", "127.0.0.1"),
    ],
)
def test_shorten_ip(config_module, address, full, net24, net16):
    parsed = ipaddress.ip_address(address)
    assert str(config_module.shorten_ip(parsed, None)) == full
    assert str(config_module.shorten_ip(parsed, (24, 48))) == net24
    assert str(config_module.shorten_ip(parsed, (16, 32))) == net16


@pytest.mark.parametrize("display", ["full", "short"])
def test_pages_shorten_keys_but_still_copy_them(monkeypatch, app_client, display):
    import app as app_module

    monkeypatch.setattr(app_module.Config, "KEY_DISPLAY", display)
    monkeypatch.setattr(app_module.Config, "REQUIRE_LOGIN", False)
    application = app_module.create_app()
    _, mock_client = app_client
    mock_client.list_streams.return_value = [
        {
            "id": "s1",
            "name": "Cam",
            "app": "live",
            "publish_key": KEY,
            "play_key": KEY,
            "stats_key": KEY,
            "players": [{"id": "p1", "name": "Default", "play_key": KEY}],
        }
    ]
    page = application.test_client().get("/").get_data(as_text=True)
    buttons = [
        (copied, text)
        for copied, text in re.findall(
            r'<button[^>]*data-url="([^"]*)"[^>]*>\s*(.*?)\s*</button>', page
        )
        if KEY in copied
    ]
    assert len(buttons) == 4  # publish key, play URL, play key, statistics URL
    shown_key = KEY if display == "full" else "live_012…cdef"
    for copied, text in buttons:
        assert text == copied.replace(KEY, shown_key)


def test_keys_that_are_not_text_do_not_break_the_page(config_module):
    assert config_module.shorten_key(7, 7) == "7…7"


def test_the_login_log_line_shortens_the_address(monkeypatch, app_client, caplog):
    import app as app_module

    monkeypatch.setattr(app_module.Config, "LOG_IP_PREFIXES", (24, 48))
    application = app_module.create_app()
    application.config["WTF_CSRF_ENABLED"] = False
    application.test_client().post(
        "/login",
        data={"username": "admin", "password": "wrong"},
        environ_base={"REMOTE_ADDR": "100.100.100.6"},
    )
    assert "from 100.100.100.0" in caplog.text
    assert "100.100.100.6" not in caplog.text
