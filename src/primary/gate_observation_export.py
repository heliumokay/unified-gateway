"""Authenticated, bounded Gate observation HTTP adapter; no control operations."""
from __future__ import annotations
import hashlib
import hmac
import ipaddress
import json
import os
import re
import threading
import time
from urllib.parse import parse_qs, urlsplit
from gate_observation import (PROTOCOL, VALUE_FIELDS, SCHEMA, HASH_FIELDS, BOOL_FIELDS,
    CONTEXT_FIELDS, VERDICTS, SOURCES, CRITIC_CLASSES, ERROR_CODES, TOKEN, MAX_RECORD_BYTES)

PATH = '/admin/gate-observations'
MAX_URL = 2048
MAX_BODY = 512 * 1024
READ_SECONDS = 0.1
READER_INTERVAL_SECONDS = 0.25
# Shared by every Gate export request in this Primary process. This slot is
# separate from every producer/control lock; request threads never wait for it.
_READER_SLOT = threading.BoundedSemaphore(1)
_LAST_READER_STARTED = None
MAX_INT = 2**63 - 1
HASH = re.compile(r'[a-f0-9]{64}')
EPOCH = re.compile(r'[a-f0-9]{32}')
HEADER = frozenset(('source_id', 'source_epoch', 'capacity', 'high_seq',
                    'lowest_retained_seq', 'capture_incomplete', 'instance_invalid'))
PAGE = HEADER | {'protocol', 'source_component', 'source_authority', 'after_seq',
                 'through_seq', 'rows', 'next_seq', 'next_anchor', 'anchor_retained', 'anchor_verified'}
ROW = frozenset(VALUE_FIELDS) | {'schema', 'source_epoch', 'seq', 'captured_at_ms', 'operation', 'source_sha256'}
ERROR_STATUS = {'invalid_query':400, 'cursor_invalid':400, 'anchor_required':400,
                'epoch_changed':409, 'window_expired':409, 'anchor_mismatch':409,
                'reader_busy':503, 'window_changed':503, 'read_budget':503, 'source_unavailable':503}


def failure(code='source_unavailable'):
    return ERROR_STATUS[code], {'protocol':PROTOCOL, 'error':code, 'diagnostic':None}


def integer(value): return type(value) is int and 0 <= value <= MAX_INT


def enum(value, allowed, nullable=False):
    return (nullable and value is None) or (type(value) is str and len(value) <= 64 and value in allowed)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')


def detached_page(page):
    # Do not return producer-owned containers after validating them. Copy only a
    # bounded shape; all retained values must later pass strict scalar checks.
    if type(page) is not dict or len(page) > len(PAGE): raise ValueError('page_shape')
    page = dict(page)
    if 'error' in page:
        diagnostic = page.get('diagnostic')
        if diagnostic is not None:
            if type(diagnostic) is not dict or len(diagnostic) != len(HEADER): raise ValueError('error_shape')
            page['diagnostic'] = dict(diagnostic)
    else:
        rows = page.get('rows')
        if type(rows) is not list or len(rows) > 64: raise ValueError('row_shape')
        copied = []
        for row in rows:
            if type(row) is not dict or len(row) != len(ROW): raise ValueError('row_shape')
            copied.append(dict(row))
        page['rows'] = copied
    return page


def header_valid(value):
    return (type(value) is dict and all(type(k) is str for k in value) and set(value) == HEADER and
        type(value['source_epoch']) is str and EPOCH.fullmatch(value['source_epoch']) and
        type(value['source_id']) is str and HASH.fullmatch(value['source_id']) and
        value['source_id'] == hashlib.sha256(b'gate-observation-source/1:' + value['source_epoch'].encode()).hexdigest() and
        type(value['capacity']) is int and 1 <= value['capacity'] <= 4096 and integer(value['high_seq']) and
        type(value['lowest_retained_seq']) is int and value['lowest_retained_seq'] == max(1, value['high_seq']-value['capacity']+1) and
        all(type(value[k]) is bool for k in ('capture_incomplete','instance_invalid')) and
        (not value['instance_invalid'] or value['capture_incomplete']))


def checked_row(row, epoch, seq):
    if (type(row) is not dict or any(type(k) is not str for k in row) or set(row) != ROW or
        any(v is not None and type(v) not in (str, int, bool) for v in row.values()) or
        any(type(v) is str and len(v) > 256 for v in row.values()) or
        type(row['schema']) is not str or row['schema'] != SCHEMA or
        type(row['source_epoch']) is not str or row['source_epoch'] != epoch or
        not integer(row['seq']) or row['seq'] != seq or
        not integer(row['captured_at_ms']) or row['operation'] != 'candidate_evaluate'):
        raise ValueError('row_shape')
    for key in HASH_FIELDS:
        value = row[key]
        if value is None and key not in HASH_FIELDS[:2]: continue
        if type(value) is not str or not HASH.fullmatch(value): raise ValueError('row_hash')
    if (not enum(row['observation_kind'], ('result', 'gate_error')) or
        not enum(row['verdict'], VERDICTS, True) or not enum(row['decision_source'], SOURCES, True) or
        not enum(row['critic_result_class'], CRITIC_CLASSES) or
        type(row['gate_attempt']) is not int or row['gate_attempt'] not in (1, 2) or
        not integer(row['latency_ms']) or not integer(row['critic_protocol_attempts']) or
        any(type(row[k]) is not bool for k in BOOL_FIELDS) or
        (row['semantic_review_required'] is not None and type(row['semantic_review_required']) is not bool)):
        raise ValueError('row_values')
    for prefix in ('error', 'semantic_error'):
        present, code = row[prefix+'_present'], row[prefix+'_code']
        if type(present) is not bool or (not present and code is not None) or (
            present and not enum(code, ERROR_CODES | {'unknown_source_error'})):
            raise ValueError('row_error')
    if row['observation_kind'] == 'result':
        if row['verdict'] is None or row['verdict_sha256'] is None or row['decision_source'] is None or row['error_present']:
            raise ValueError('row_result')
    elif row['verdict'] is not None or row['verdict_sha256'] is not None or not row['error_present']:
        raise ValueError('row_error')
    for key in CONTEXT_FIELDS:
        value = row[key]
        if value is None: continue
        if key == 'attachment_epoch':
            if not integer(value) or value == 0: raise ValueError('row_context')
        elif type(value) is not str or TOKEN.fullmatch(value) is None:
            raise ValueError('row_context')
    mask = row['correlation_invalid_mask']
    incomplete = any(row[k] is None for k in CONTEXT_FIELDS)
    if (not integer(mask) or mask >= 1 << len(CONTEXT_FIELDS) or
        type(row['correlation_incomplete']) is not bool or row['correlation_incomplete'] != incomplete or
        type(row['correlation_shape_invalid']) is not bool or
        any(mask & (1 << index) and row[key] is not None for index, key in enumerate(CONTEXT_FIELDS)) or
        (row['correlation_shape_invalid'] and (mask != 0 or any(row[k] is not None for k in CONTEXT_FIELDS)))):
        raise ValueError('row_context')
    digest = row['source_sha256']
    if type(digest) is not str or not HASH.fullmatch(digest): raise ValueError('row_hash')
    body = canonical({k: v for k, v in row.items() if k != 'source_sha256'})
    if len(body) > MAX_RECORD_BYTES or hashlib.sha256(body).hexdigest() != digest:
        raise ValueError('row_hash')


def checked_page(page, query):
    if (type(page) is not dict or any(type(k) is not str for k in page) or
        type(page.get('protocol')) is not str or page['protocol'] != PROTOCOL): raise ValueError('page_shape')
    if 'error' in page:
        if (set(page) != {'protocol','error','diagnostic'} or not enum(page['error'], ERROR_STATUS) or
            (page['diagnostic'] is not None and not header_valid(page['diagnostic']))): raise ValueError('error_shape')
        if page['error'] == 'epoch_changed' and (query['source_epoch'] is None or page['diagnostic'] is None):
            raise ValueError('error_epoch')
        if page['diagnostic'] is not None and query['source_epoch'] is not None:
            same_epoch = page['diagnostic']['source_epoch'] == query['source_epoch']
            if same_epoch == (page['error'] == 'epoch_changed'): raise ValueError('error_epoch')
        return ERROR_STATUS[page['error']]
    if (set(page) != PAGE or not header_valid({k:page[k] for k in HEADER}) or
        page['instance_invalid'] is not False or type(page['source_component']) is not str or
        page['source_component'] != 'primary_gate' or type(page['source_authority']) is not str or
        page['source_authority'] != 'semantic_evidence' or not integer(page['after_seq']) or
        page['after_seq'] != query['after_seq'] or not integer(page['next_seq']) or
        not integer(page['through_seq']) or not page['after_seq'] <= page['through_seq'] <= page['high_seq'] or
        (query['source_epoch'] is not None and page['source_epoch'] != query['source_epoch']) or
        (query['through_seq'] is not None and page['through_seq'] != query['through_seq']) or
        type(page['rows']) is not list or len(page['rows']) != min(query['limit'], page['through_seq']-page['after_seq']) or
        any(type(page[k]) is not bool for k in ('anchor_retained','anchor_verified'))): raise ValueError('page_shape')
    retained = page['after_seq'] > 0 and page['after_seq'] >= page['lowest_retained_seq']
    if (page['anchor_retained'] != retained or page['anchor_verified'] != retained or
        (retained and query['anchor'] is None) or
        (page['rows'] and page['after_seq']+1 < page['lowest_retained_seq'])): raise ValueError('anchor_shape')
    for offset, row in enumerate(page['rows'], page['after_seq']+1):
        checked_row(row, page['source_epoch'], offset)
    if page['next_anchor'] is not None and (type(page['next_anchor']) is not str or not HASH.fullmatch(page['next_anchor'])):
        raise ValueError('anchor_shape')
    if page['rows']:
        if page['next_seq'] != page['rows'][-1]['seq'] or page['next_anchor'] != page['rows'][-1]['source_sha256']: raise ValueError('cursor_shape')
    elif page['after_seq'] != page['through_seq'] or page['next_seq'] != page['after_seq'] or page['next_anchor'] != query['anchor']:
        raise ValueError('empty_page_shape')
    return 200


def _failed(code='source_unavailable'):
    status, page = failure(code)
    return status, page, None


def response(method, target, peer, headers, gate, environ=None):
    """Compatibility view; the HTTP handler should send response_bytes instead."""
    status, page, _ = _response(method, target, peer, headers, gate, environ)
    return status, page


def response_bytes(method, target, peer, headers, gate, environ=None):
    """Return the bytes serialized within admission; never re-encode a page.

    Authentication/query/admission rejection has only a fixed small error body.
    Socket writes are outside the slot and retain the handler's socket timeout.
    """
    status, page, body = _response(method, target, peer, headers, gate, environ)
    if body is None:
        body = (b'{"error":"not_found"}' if status == 404 else
                b'{"diagnostic":null,"error":"' + page['error'].encode('ascii') +
                b'","protocol":"gate-observation-export/1"}')
    return status, body


def _response(method, target, peer, headers, gate, environ=None):
    global _LAST_READER_STARTED
    env = os.environ if environ is None else environ
    denied = (404, {'error':'not_found'}, None)
    try:
        if method != 'GET' or not ipaddress.ip_address(peer).is_loopback: return denied
        items = list(headers.items())
        if any(k.lower() in {'forwarded','x-real-ip'} or k.lower().startswith('x-forwarded-') for k, _ in items): return denied
        authorization = [v for k, v in items if k.lower() == 'authorization']
        token_path = env.get('GATEWAY_LEDGER_EXPORT_TOKEN_FILE')
        if not token_path or len(authorization) != 1: return denied
        with open(token_path, 'rb') as source: token = source.read(130).strip().decode('ascii')
        if not HASH.fullmatch(token) or not isinstance(authorization[0], str) or not hmac.compare_digest(authorization[0], 'Bearer '+token): return denied
    except Exception: return denied
    try:
        if type(target) is not str or len(target) > MAX_URL or any(ord(c) < 33 or ord(c) > 126 for c in target): return _failed('invalid_query')
        parsed = urlsplit(target)
        if parsed.path != PATH: return denied
        if parsed.scheme or parsed.netloc or parsed.fragment: return _failed('invalid_query')
        values = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=5)
        if set(values)-{'after_seq','source_epoch','through_seq','limit','anchor'} or any(len(v)!=1 for v in values.values()): return _failed('invalid_query')
        query = dict(source_epoch=None, after_seq=0, through_seq=None, limit=64, anchor=None)
        for key in ('after_seq','through_seq','limit'):
            if key in values:
                value = values[key][0]
                if not re.fullmatch(r'[0-9]{1,19}', value): return _failed('invalid_query')
                query[key] = int(value)
                if not integer(query[key]) or (key == 'limit' and not 1 <= query[key] <= 64): return _failed('invalid_query')
        for key, pattern in (('source_epoch',EPOCH),('anchor',HASH)):
            if key in values:
                query[key] = values[key][0]
                if not pattern.fullmatch(query[key]): return _failed('invalid_query')
        if ((query['source_epoch'] is None and (query['after_seq'] != 0 or query['through_seq'] is not None or query['anchor'] is not None)) or
            (query['after_seq'] == 0 and query['anchor'] is not None) or
            (query['through_seq'] is not None and query['through_seq'] < query['after_seq'])): return _failed('invalid_query')
    except Exception: return _failed('invalid_query')
    acquired = False
    try:
        acquired = _READER_SLOT.acquire(False)
        if not acquired: return _failed('reader_busy')
        started = time.monotonic()
        if _LAST_READER_STARTED is not None and started-_LAST_READER_STARTED < READER_INTERVAL_SECONDS:
            return _failed('reader_busy')
        _LAST_READER_STARTED = started
        deadline = started + READ_SECONDS
        page = detached_page(gate.read_observations(**query))
        status = checked_page(page, query)
        body = json.dumps(page, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
        if len(body) > MAX_BODY or time.monotonic() > deadline: return _failed()
        return status, page, body
    except Exception: return _failed()
    finally:
        if acquired: _READER_SLOT.release()
