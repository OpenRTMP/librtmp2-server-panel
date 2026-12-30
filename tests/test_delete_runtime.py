import hashlib
import hmac
import json
import os
import re
from pathlib import Path
from unittest.mock import patch
from flask_test_utils import configure_testing_app

from lrtmp2_client import DELETE_ROUTE_MIN_GUNICORN_TIMEOUT_SECONDS


def test_container_uses_threaded_gunicorn_for_long_running_deletes():
    repository_root = Path(__file__).resolve().parents[1]
    dockerfile = (repository_root / "Dockerfile").read_text(encoding="utf-8")
    match = re.search(r"^CMD\s+(\[.*\])\s*$", dockerfile, flags=re.MULTILINE)

    assert match is not None, "Dockerfile must use a JSON-array CMD"
    command = json.loads(match.group(1))

    # The bind/worker flags live in entrypoint.sh so an operator bind in
    # GUNICORN_CMD_ARGS or gunicorn.conf.py is not overridden by the image CMD.
    assert command == ["app:app"]
    entrypoint = (repository_root / "entrypoint.sh").read_text(encoding="utf-8")
    assert "--worker-class panel_worker.PanelWorker --threads 4 --timeout 450" in entrypoint
    match = re.search(r"--timeout\s+(\d+)", entrypoint)
    assert match is not None
    assert int(match.group(1)) >= DELETE_ROUTE_MIN_GUNICORN_TIMEOUT_SECONDS


def test_delete_stream_logs_api_failure(monkeypatch):
    with patch("app.Lrtmp2Client") as mock_client_cls:
        from lrtmp2_client import Lrtmp2ApiError

        mock_client = mock_client_cls.return_value
        mock_client.health.return_value = {"rtmps_enabled": False}
        mock_client.list_streams.return_value = []
        mock_client.delete_stream.side_effect = Lrtmp2ApiError("delete failed")

        import app as app_module

        monkeypatch.setattr(app_module.Config, "SESSION_COOKIE_SECURE", False)
        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()
        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )

        with patch.object(application.logger, "warning") as log_warning:
            response = client.post("/streams/fail/delete")

        expected_tag = hmac.new(
            application.config["SECRET_KEY"].encode(), b"fail", hashlib.sha256
        ).hexdigest()[:12]
        assert response.status_code == 302
        log_warning.assert_called_once_with(
            "Delete stream failed (stream_tag=%s): %s",
            expected_tag,
            mock_client.delete_stream.side_effect,
        )


def test_delete_stream_rejects_when_drain_slots_are_exhausted(monkeypatch):
    with patch("app.Lrtmp2Client") as mock_client_cls:
        mock_client = mock_client_cls.return_value
        mock_client.health.return_value = {"rtmps_enabled": False}
        mock_client.list_streams.return_value = []

        import app as app_module

        monkeypatch.setattr(app_module.Config, "SESSION_COOKIE_SECURE", False)
        application = app_module.create_app()
        configure_testing_app(application)
        client = application.test_client()
        client.post(
            "/login",
            data={"username": "admin", "password": os.environ["PASSWORD"]},
        )

        with patch.object(app_module._stream_delete_drain_slots, "acquire", return_value=False):
            response = client.post("/streams/slow/delete")

        assert response.status_code == 302
        mock_client.delete_stream.assert_not_called()
        with client.session_transaction() as sess:
            assert "Too many stream deletions are already in progress" in (
                sess.get("flash_error") or ""
            )
