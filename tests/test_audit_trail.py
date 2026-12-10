import json

from fastapi.testclient import TestClient

from py_audit_trail import AuditStore, create_app, make_diff, redact
from py_audit_trail.app import format_audit_event
from py_audit_trail.cli import build_parser


def test_redaction_and_diff():
    assert redact({"password": "x"})["password"] == "[REDACTED]"
    diff = make_diff({"a": 1, "secret": "old"}, {"a": 2, "secret": "new"})
    assert diff["a"] == {"before": 1, "after": 2}
    assert diff["secret"]["after"] == "[REDACTED]"


def test_store_query_filters():
    store = AuditStore()
    store.record("ada", "item.create", "item:1", diff={"x": {"before": None, "after": 1}})
    store.record("bob", "item.delete", "item:1")
    assert len(store.query(actor="ada")) == 1
    assert store.query(action="item.delete")[0]["actor"] == "bob"


def test_format_event_is_json():
    assert (
        json.loads(format_audit_event({"actor": "ada", "password": "x"}))["password"]
        == "[REDACTED]"
    )


def test_middleware_records_and_correlates():
    store = AuditStore()
    app = create_app(store)
    with TestClient(app) as client:
        response = client.post(
            "/items",
            json={"name": "widget", "password": "hunter2"},
            headers={"x-user-id": "ada", "x-request-id": "req-123"},
        )
        assert response.status_code == 200
        assert response.headers["X-Request-ID"] == "req-123"
        events = store.query(actor="ada")
        assert events[0]["action"] == "item.create"
        assert events[0]["diff"]["password"]["after"] == "[REDACTED]"


def test_cli_defaults():
    args = build_parser().parse_args(["query"])
    assert args.limit == 50
