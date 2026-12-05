"""Best-effort record of one actual backend exchange, outside control authority."""
import hashlib
from uuid import uuid4
from raw_archive_client import snapshot


class BackendObservation:
    def __init__(self, context, emit):
        self.context = dict(context)
        self.emit = emit
        self.group = 'backend-' + uuid4().hex
        self.metadata = {k: v for k, v in context.items()
                         if k in ('request_id', 'transaction_id', 'edge_transaction_id', 'run_step_id')}
        self.metadata['capture_group_id'] = self.group

    def request(self, body):
        try:
            snapshot('primary_backend_request', body, **self.metadata, content_type='application/json')
        except Exception:
            pass

    def response(self, body, *, status, content_type, outcome, framing=None):
        # Artifact completeness refers to this bounded snapshot. The outcome
        # distinguishes backend EOF from interruption, size limit, or no headers.
        try:
            meta = dict(self.metadata, capture_outcome=outcome)
            if type(status) is int and 100 <= status <= 599:
                meta['status'] = status
            mime = content_type.partition(';')[0].strip().lower()
            if mime in ('application/json', 'text/event-stream'):
                meta['content_type'] = mime
            snapshot('primary_backend_response', body, **meta)
        except Exception:
            pass
        try:
            self.emit('primary_backend_exchange_observed', **self.context,
                      capture_group_id=self.group, capture_outcome=outcome,
                      upstream_status=status, observed_bytes=len(body),
                      observed_sha256=hashlib.sha256(body).hexdigest(), framing=framing or {})
        except Exception:
            pass

    def headers_unavailable(self):
        self.response(b'', status=None, content_type='', outcome='headers_unavailable')
