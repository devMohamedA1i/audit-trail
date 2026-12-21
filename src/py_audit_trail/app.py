"""FastAPI audit middleware and demo app."""

from __future__ import annotations

import json
import logging
import time
import uuid

from fastapi import FastAPI, Query, Request
from starlette.middleware.base import BaseHTTPMiddleware

from .store import AuditStore, make_diff, redact

logger = logging.getLogger("audit")


def format_audit_event(event):
    return json.dumps(redact(event), sort_keys=True, default=str)


class AuditMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, store, actor_header="x-user-id"):
        super().__init__(app)
        self.store = store
        self.actor_header = actor_header

    async def dispatch(self, request, call_next):
        started = time.perf_counter()
        raw_req_id = (
            (request.headers.get("x-request-id") or "")
            .replace("\r", "")
            .replace("\n", "")
            .strip()[:128]
        )
        request_id = raw_req_id or uuid.uuid4().hex
        actor = request.headers.get(self.actor_header) or "anonymous"
        ip = request.client.host if request.client else None
        before = getattr(request.state, "audit_before", {})
        response = await call_next(request)
        duration_ms = (time.perf_counter() - started) * 1000
        after = getattr(request.state, "audit_after", {})
        diff = make_diff(before, after) if after else {}
        resource = getattr(request.state, "audit_resource", request.url.path)
        action = getattr(request.state, "audit_action", f"{request.method} {request.url.path}")
        event_id = self.store.record(
            actor=actor,
            action=action,
            resource=resource,
            request_id=request_id,
            ip_address=ip,
            status_code=response.status_code,
            duration_ms=duration_ms,
            diff=diff,
            metadata={"method": request.method, "path": request.url.path},
        )
        logger.info(
            format_audit_event(
                {
                    "id": event_id,
                    "actor": actor,
                    "action": action,
                    "request_id": request_id,
                    "status_code": response.status_code,
                }
            )
        )
        response.headers["X-Request-ID"] = request_id
        return response


def create_app(store=None):
    store = store or AuditStore()
    app = FastAPI(title="py-audit-trail demo", version="0.1.0")
    app.add_middleware(AuditMiddleware, store=store)
    app.state.store = store
    items = {}
    counter = {"next": 1}

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.get("/audit")
    async def audit(
        actor: str | None = None,
        action: str | None = None,
        limit: int = Query(default=50, ge=1, le=1000),
    ):
        return {"events": store.query(actor=actor, action=action, limit=limit)}

    @app.post("/items")
    async def create_item(payload: dict, request: Request):
        item_id = counter["next"]
        counter["next"] += 1
        item = {"id": item_id, **payload}
        items[item_id] = item
        request.state.audit_action = "item.create"
        request.state.audit_resource = f"item:{item_id}"
        request.state.audit_before = {}
        request.state.audit_after = item
        return item

    return app
