# py-audit-trail

Structured JSON audit logger for FastAPI capturing actor, action, resource diff, IP, status, duration, and request correlation IDs in SQLite.

Built in Python for FastAPI and modern backend engineering—production-ready, async-friendly, and tested offline without external services.

## Problem

Application logs are not an audit trail: they are hard to query and easy to lose. This package records security-relevant mutations as structured events with redacted diffs.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Run the demo API:

```bash
py-audit-trail serve --db audit.db --port 8080
```

3. Create an item and inspect its audit event:

```bash
curl -s localhost:8080/items -H 'x-user-id: ada' -H 'x-request-id: req-1' -H 'Content-Type: application/json' -d '{"name":"widget"}'
curl -s 'localhost:8080/audit?actor=ada'
```

## Architecture

`AuditMiddleware` assigns or forwards `X-Request-ID`, reads the actor from `x-user-id`, times the request, and writes an event after the response. Handlers can set `request.state.audit_before`, `audit_after`, `audit_action`, and `audit_resource`; sensitive keys are redacted before storage or logging.

## Usage

```python
from py_audit_trail import AuditMiddleware, AuditStore
from fastapi import FastAPI

app = FastAPI()
app.add_middleware(AuditMiddleware, store=AuditStore("audit.db"))
```

CLI commands: `query [--db PATH] [--actor NAME] [--action ACTION] [--limit N]` and `serve [--db PATH] [--host HOST] [--port PORT]`.

## License

Apache-2.0. See [LICENSE](LICENSE).
