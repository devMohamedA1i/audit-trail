from fastapi.testclient import TestClient

from py_audit_trail.app import create_app
from py_audit_trail.store import redact


def test_redacts_compound_secret_keys_and_bounds_audit_limit():
    cleaned = redact({"access_token": "abc", "x-api-key": "xyz", "client_secret": "s", "ok": 1})
    assert cleaned["access_token"] == "[REDACTED]"
    assert cleaned["x-api-key"] == "[REDACTED]"
    assert cleaned["client_secret"] == "[REDACTED]"
    assert cleaned["ok"] == 1
    client = TestClient(create_app())
    assert client.get("/audit?limit=-1").status_code == 422
