"""Structured JSON audit trail for FastAPI."""

from .app import AuditMiddleware, create_app, format_audit_event
from .store import AuditStore, make_diff, redact

__version__ = "0.1.0"
__all__ = [
    "AuditMiddleware",
    "AuditStore",
    "create_app",
    "format_audit_event",
    "make_diff",
    "redact",
]
