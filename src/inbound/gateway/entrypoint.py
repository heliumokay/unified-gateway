"""Inbound ASGI composition.

RequestContext attaches request identity and observes disconnect; Boundary(cursor)
archives Cursor-facing bytes; CursorP0CompatibilityApp translates Chat/Responses;
Boundary(normalized) archives post-compatibility bytes; then inbound api.
Control-surface canary is not part of this stack.
"""
from .app import api
from .request_context import RequestContextMiddleware
from .raw_archive_client import Boundary
from .p0_compat_asgi import CursorP0CompatibilityApp

app = RequestContextMiddleware(Boundary(
    CursorP0CompatibilityApp(Boundary(api, "normalized")), "cursor"))
