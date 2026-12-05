from __future__ import annotations

POLICY = "p1-v1.1.2-inbound-stream-closure"
ERROR_CODE = "primary_stream_incomplete"
ERROR_MESSAGE = (
    "The Primary stream ended before a complete authorized response was delivered. "
    "Treat any partial output as incomplete; no terminal success was accepted."
)
