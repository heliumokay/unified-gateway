"""Read the same authorized response on an exact retry after transport confirmation.

No execution owner, new publication, attachment epoch or delivery-state mutation.
The existing confirmed-spool retention window is the only replay lifetime.
"""
import time

from authorized_spool import AuthorizedSpoolError
from durable_run_ledger import CONFIRMED_SPOOL_SCRUB_GRACE_SECONDS

POLICY = 'confirmed-exact-response-replay/1'

def eligible(snapshot, *, now_ms):
    if not isinstance(snapshot, dict) or snapshot.get('delivery_state') != 'CONFIRMED':
        return False
    confirmed = snapshot.get('confirmed_at_ms')
    expires = snapshot.get('expires_at_ms')
    if type(confirmed) is not int or type(expires) is not int or confirmed <= 0:
        return False
    if not isinstance(snapshot.get('authorized_spool_ref'), str) or snapshot['authorized_spool_ref'].startswith('scrubbed:'):
        return False
    return confirmed <= now_ms < min(expires, confirmed + CONFIRMED_SPOOL_SCRUB_GRACE_SECONDS * 1000)

def serve(handler, *, request_id, ledger_result, bridge_result, write_chunk, log_event,
          client_requested_stream):
    """Called only after attach validated the exact key and raised CONFIRMED.

    True means the response (or a typed integrity failure) was handled. False
    keeps the existing expired/unavailable response; never regenerates a result.
    """
    step = str(ledger_result['run_step_id'])
    if ledger_result.get('execution_state') != 'COMPLETED':
        return False
    now = lambda: int(time.time() * 1000)
    snapshot = handler.state.durable_run_ledger.delivery_snapshot(step)
    if not eligible(snapshot, now_ms=now()):
        return False
    try:
        loaded = handler._load_spooled_publication(step)
        if loaded is None:
            return False
        publication, current = loaded
        if not eligible(current, now_ms=now()):
            return False
        if publication.candidate_sha256 != snapshot.get('candidate_hash'):
            raise AuthorizedSpoolError('confirmed candidate changed')
    except AuthorizedSpoolError:
        handler.state.metrics.inc('confirmed_exact_retry_integrity_failed_total')
        log_event('confirmed_exact_retry_integrity_failed', request_id=request_id, run_step_id=step)
        handler._send_json(500, {'error': {'code': 'authorized_spool_integrity_failed',
            'message': 'Stored authorized response failed integrity validation.'}}, request_id)
        return True

    candidate = publication.candidate
    if bool(candidate.is_stream) != bool(client_requested_stream):
        return False
    # Transport-only cache read: never bind this response to the old closed
    # attachment or issue another delivery receipt against that attachment.
    try:
        handler.send_response(candidate.status, candidate.reason)
        handler.send_header('Content-Type', candidate.content_type)
        handler.send_header('Cache-Control', 'no-store')
        handler.send_header('X-Primary-Controller', 'unified-gateway-primary')
        handler.send_header('X-Request-ID', request_id)
        handler.send_header('X-Primary-Transaction-ID', publication.publication_id)
        handler.send_header('X-Primary-Candidate-SHA256', publication.candidate_sha256)
        handler.send_header('X-Primary-Confirmed-Response-Replay', POLICY)
        if bridge_result is not None:
            for key, value in bridge_result.response_headers().items():
                handler.send_header(key, value)
        if candidate.is_stream:
            handler.send_header('Transfer-Encoding', 'chunked')
            handler.send_header('Connection', 'close')
        else:
            handler.send_header('Content-Length', str(len(candidate.body)))
        handler.end_headers()
        if handler.command != 'HEAD':
            for offset in range(0, len(candidate.body), 65536):
                chunk = candidate.body[offset:offset + 65536]
                if candidate.is_stream:
                    write_chunk(handler, chunk)
                else:
                    handler.wfile.write(chunk)
            if candidate.is_stream:
                handler.wfile.write(b'0\r\n\r\n')
        handler.wfile.flush()
        handler.close_connection = True
        handler.state.metrics.inc('confirmed_exact_retry_served_total')
        log_event('confirmed_exact_retry_served', request_id=request_id, run_step_id=step,
            transaction_id=publication.publication_id, candidate_sha256=publication.candidate_sha256,
            primary_compute_started=False, new_publication=False)
    except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
        handler.close_connection = True
        handler.state.metrics.inc('confirmed_exact_retry_write_failed_total')
        log_event('confirmed_exact_retry_write_failed', request_id=request_id, run_step_id=step)
    return True
