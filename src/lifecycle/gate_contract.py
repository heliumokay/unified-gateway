"""Pure shared wire validation, extracted verbatim from the reviewed producer adapter."""

import hashlib, json, re

from gate_observation import PROTOCOL, VALUE_FIELDS, SCHEMA, HASH_FIELDS, BOOL_FIELDS, CONTEXT_FIELDS, VERDICTS, SOURCES, CRITIC_CLASSES, ERROR_CODES, TOKEN, MAX_RECORD_BYTES

MAX_BODY = 512 * 1024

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

def integer(value): return type(value) is int and 0 <= value <= MAX_INT

def enum(value, allowed, nullable=False):
    return (nullable and value is None) or (type(value) is str and len(value) <= 64 and value in allowed)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')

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
