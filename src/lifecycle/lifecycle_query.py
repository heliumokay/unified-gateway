"""Bounded, read-only query of projected facts. No collector/control imports."""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import sys
import time

# Installed siblings are root-owned; isolated CLI execution excludes cwd/env.
sys.path.insert(0, str(Path(__file__).resolve().parent))

PROTOCOL = 'lifecycle-query/1'
MAX_BODY = 512 * 1024
MAX_ROOTS = 32
READ_SECONDS = .5
DB = '/var/lib/unified-gateway/lifecycle/metadata.db'
SOURCES = ('primary_ledger',)
LIVE_INTAKE_SOURCE = 'intake_live'
from component_query import NAMES as COMPONENTS, CATALOG_PIN as COMPONENT_PIN, source as component_source, coverage as component_coverage
from gate_query import NAME as GATE, CATALOG_PIN, source as gate_source, coverage as gate_coverage, project as gate_project
SELECTORS = ('request_hash', 'edge_transaction_id', 'request_id', 'agent_run_id', 'run_step_id')
TOKEN = re.compile(r'[A-Za-z0-9._:/-]{1,256}')
HASH = re.compile(r'[a-f0-9]{64}')
PRODUCER_COUNTERS = frozenset('''pid started_at_ms generated_at_ms queue_depth intake_facts_written_total
intake_facts_duplicates_total intake_facts_dropped_total intake_facts_write_error_total
intake_facts_enqueue_error_total status_write_error_total'''.split())
PRODUCER_FIELDS = PRODUCER_COUNTERS | {'schema', 'producer_instance_id', 'producer_state',
    'enabled', 'worker_alive', 'last_successful_commit_at_ms'}
PRODUCER_ERROR_COUNTERS = ('intake_facts_dropped_total', 'intake_facts_write_error_total',
    'intake_facts_enqueue_error_total', 'status_write_error_total')
DETAIL_KEYS = frozenset('''terminal_state phase kind mode delivery_state replayable
edge_transaction_id attachment_id attachment_epoch control_id typed_error_code retry_scope
rollover_id from_run_step_id to_run_step_id publication_id candidate_hash spool_sha256
last_delivered_event_offset publication_authorized_event_offset after_primary_inbound_close
terminal_reason decision reason_code observation_class effect_class rule_version tool_call_id_sha256 authorized_fingerprint_sha256 transcript_fingerprint_sha256 result_sha256 input_sha256 output_sha256 request_hash effect_projection_sha256 observed_tool_count latency_ms http_status route context_mode transaction_id response_status opened_at_ms closed_at_ms request_id_origin hop_ordinal
authorized_event_offset reattached primary_transaction_id'''.split())
COLUMNS = '''fact_seq,fact_id,source,source_id,source_rowid,source_sha256,fact_class,fact_type,
source_component,source_authority,occurred_at_ms,recorded_at_ms,edge_transaction_id,
request_id,request_id_origin,request_hash,agent_run_id,run_step_id,attachment_id,
attachment_epoch,ledger_event_offset,payload_sha256,metadata_json,schema_version'''

class QueryError(Exception):
    pass

def require(ok, code):
    if not ok:
        raise QueryError(code)

def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=True)

def identity(path):
    s = path.stat()
    return hashlib.sha256(canonical([s.st_dev, s.st_ino]).encode()).hexdigest()

def valid_token(v):
    return isinstance(v, str) and TOKEN.fullmatch(v) is not None

def parser():
    p = argparse.ArgumentParser(description='Read projected lifecycle facts; no control authority.')
    select = p.add_mutually_exclusive_group(required=True)
    select.add_argument('--status', action='store_true')
    for key in SELECTORS:
        select.add_argument('--' + key.replace('_', '-'))
    p.add_argument('--view', choices=('timeline', 'execution', 'control', 'delivery'), default='timeline')
    p.add_argument('--limit', type=int, default=100)
    p.add_argument('--cursor')
    return p

def validate(args):
    require(type(args.limit) is int and 1 <= args.limit <= 200, 'limit_range')
    require(args.view in ('timeline', 'execution', 'control', 'delivery'), 'view')
    selected = [(k, getattr(args, k, None)) for k in SELECTORS if getattr(args, k, None) is not None]
    require((args.status and not selected) or (not args.status and len(selected) == 1), 'selector')
    if args.status:
        require(not args.cursor, 'status_cursor')
        return None
    key, value = selected[0]
    require(valid_token(value), 'selector_format')
    if key == 'request_hash': require(HASH.fullmatch(value) is not None, 'hash_format')
    if key == 'request_id': require(re.fullmatch(r'[A-Za-z0-9._:-]{1,128}', value) is not None, 'request_id_format')
    require(args.cursor is None or (isinstance(args.cursor, str) and len(args.cursor) <= 4096), 'cursor_size')
    return [key, value]

def decode_cursor(raw):
    try:
        v = json.loads(base64.b64decode(raw.encode(), altchars=b'-_', validate=True))
        require(isinstance(v, dict) and set(v) in ({'version','db','sources','selector','view','upper','after','anchor'}, {'version','db','sources','selector','view','upper','after','anchor','coverage_upper'}), 'cursor_shape')
        require('coverage_upper' not in v or type(v['coverage_upper']) is int and 0 <= v['coverage_upper'] < 2**63, 'cursor_coverage')
        require(v['version'] == 1 and type(v['upper']) is int and 0 <= v['upper'] < 2**63, 'cursor_upper')
        require(isinstance(v['after'], list) and len(v['after']) == 2 and all(type(x) is int and -(2**63) < x < 2**63 for x in v['after']), 'cursor_position')
        require(0 < v['after'][1] <= v['upper'] and isinstance(v['anchor'], str) and HASH.fullmatch(v['anchor']), 'cursor_anchor')
        return v
    except QueryError: raise
    except Exception: raise QueryError('cursor_invalid') from None

def producer_observation(value, now, required):
    """Optional diagnostic corruption degrades health; it never hides facts.

    This independent validator deliberately imports no collector, source reader,
    or runtime module. Report fields are bounded numeric/boolean/identity data.
    """
    valid_int = lambda v: type(v) is int and 0 <= v < 2**63
    observation = {'status': 'missing' if value is None else 'invalid', 'observed_at_ms': None}
    if isinstance(value, dict) and not set(value) - {'status', 'observed_at_ms', 'report'} and valid_int(value.get('observed_at_ms')):
        status = value.get('status')
        if isinstance(status, str) and status in ('missing', 'invalid', 'unavailable') and 'report' not in value:
            observation = {'status': status, 'observed_at_ms': value['observed_at_ms']}
        elif status == 'observed':
            r = value.get('report')
            if (isinstance(r, dict) and set(r) == PRODUCER_FIELDS
                and r['schema'] == 'intake-producer-status/1'
                and isinstance(r['producer_state'], str) and r['producer_state'] in ('running', 'stopped')
                and isinstance(r['producer_instance_id'], str) and re.fullmatch('[a-f0-9]{32}', r['producer_instance_id'])
                and all(valid_int(r[k]) for k in PRODUCER_COUNTERS)
                and all(type(r[k]) is bool for k in ('enabled', 'worker_alive'))
                and (r['last_successful_commit_at_ms'] is None or valid_int(r['last_successful_commit_at_ms']))):
                observation = {'status':'observed', 'observed_at_ms':value['observed_at_ms'], 'report':r}
    report = observation.get('report')
    observed_age = max(0, now-observation['observed_at_ms']) if observation['observed_at_ms'] is not None else None
    report_age = max(0, now-report['generated_at_ms']) if report else None
    reasons = []
    if observation['status'] != 'observed':
        reasons.append('producer_observation_'+observation['status'])
    else:
        if observed_age > 10000 or report_age > 10000:
            reasons.append('producer_report_stale')
        if report['generated_at_ms'] > now+1000 or observation['observed_at_ms'] > now+1000:
            reasons.append('producer_clock_ahead')
        if report['producer_state'] != 'running': reasons.append('producer_stopped')
        if not report['enabled']: reasons.append('producer_disabled')
        if not report['worker_alive']: reasons.append('producer_worker_not_alive')
        if report['queue_depth']: reasons.append('producer_queue_pending')
        if any(report[k] for k in PRODUCER_ERROR_COUNTERS): reasons.append('producer_errors_or_drops_reported')
    activity = ('not_required' if not required else 'not_observed' if report is None
                else 'stale_report' if 'producer_report_stale' in reasons
                else 'degraded_report' if reasons else 'recent_report')
    health = dict(activity=activity, degraded=required and bool(reasons), report_age_ms=report_age,
                  observation_age_ms=observed_age, reasons=reasons if required else [])
    return observation, health

def sources(c, now):
    rows = c.execute('SELECT source,state_json FROM collector_cursors LIMIT 6').fetchall()
    require({r[0] for r in rows} <= set(SOURCES) | {LIVE_INTAKE_SOURCE, GATE} | COMPONENTS and 'primary_ledger' in {r[0] for r in rows}, 'source_set_requires_review')
    out = {}
    for name, raw in rows:
        require(isinstance(raw, str) and len(raw) <= 32768, 'source_state_size')
        state = json.loads(raw)
        if name in COMPONENTS:
            out[name] = component_source(state, now)
            continue
        if name == GATE:
            out[name] = gate_source(state, now)
            continue
        sid = state.get('source_id')
        require(isinstance(sid, str) and HASH.fullmatch(sid), 'source_not_initialized')
        # A stopped live producer can be sealed by the operator while its
        # captured history keeps the same source identity. Neither this mode
        # nor a successful source poll proves current producer activity.
        allowed_modes = ('live', 'sealed_snapshot') if name == LIVE_INTAKE_SOURCE else (
            ('live',) if name == 'primary_ledger' else ('sealed_snapshot',))
        require(state.get('source_mode') in allowed_modes, 'source_mode_requires_review')
        require(state.get('status') in ('ok', 'unavailable', 'new') and state.get('mode') in ('tail', 'scan'), 'source_state')
        keys = ('cursor','high_watermark','last_success_ms','last_reconciled_ms','failures')
        require(all(type(state.get(k)) is int and 0 <= state[k] < 2**63 for k in keys), 'source_counters')
        age = max(0, now - state['last_success_ms']) if state['last_success_ms'] else None
        out[name] = {k: state[k] for k in keys}
        out[name].update(source_id=sid, source_mode=state['source_mode'], status=state['status'],
                         reconciliation_in_progress=state['mode'] == 'scan', last_success_age_ms=age,
                         cursor_distance=max(0, state['high_watermark']-state['cursor']),
                         stale=age is None or age > 30000)
        if name == LIVE_INTAKE_SOURCE:
            observation, health = producer_observation(state.get('producer_observation'), now, state['source_mode'] == 'live')
            out[name].update(producer_observation=observation, producer_health=health)
    return out

def find_steps(c, upper, source_id, roots):
    if not roots: return []
    rows=c.execute('SELECT DISTINCT run_step_id FROM facts WHERE fact_seq<=? AND source=? AND source_id=?'
        ' AND edge_transaction_id IN ('+','.join('?' for _ in roots)+') AND run_step_id IS NOT NULL'
        ' ORDER BY run_step_id LIMIT ?', [upper,'primary_ledger',source_id]+roots+[MAX_ROOTS+1]).fetchall()
    steps=[r[0] for r in rows]
    require(len(steps)<=MAX_ROOTS,'too_many_steps_narrow_selector')
    return steps

def query(path, args):
    selector = validate(args)
    path = Path(path).resolve(strict=True)
    db_id = identity(path)
    start = time.monotonic()
    now = int(time.time()*1000)
    c = sqlite3.connect(path.as_uri()+'?mode=ro', uri=True, timeout=.025, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 128*1024)
        c.execute('PRAGMA query_only=ON')
        c.execute('PRAGMA trusted_schema=OFF')
        c.set_progress_handler(lambda: int(time.monotonic()-start >= READ_SECONDS), 500)
        c.execute('BEGIN')
        # Refuse views/triggers as a query schema, and never migrate/create indexes.
        schema = list(c.execute("SELECT name,type FROM sqlite_master WHERE name IN ('facts','collector_cursors')"))
        require({tuple(r) for r in schema} == {('facts','table'),('collector_cursors','table')}, 'query_schema')
        ss = sources(c, now)
        live_mode = ss.get(LIVE_INTAKE_SOURCE, {}).get('source_mode')
        out = {'protocol': PROTOCOL, 'behavior_authority': False, 'control_read_path': False,
               'query_started_at_ms': now, 'sources': ss,
               'coverage': {'g4_semantic_evidence': 'candidate_evaluate_observations' if GATE in ss else 'not_collected', 'intake': 'live_current_deployment' if live_mode == 'live' else 'not_observed',
                            'live_intake': 'live_source' if live_mode == 'live' else 'retained_snapshot' if live_mode else 'not_configured',
                            'intake_producer_activity': ss[LIVE_INTAKE_SOURCE]['producer_health']['activity'] if live_mode == 'live' else 'not_observed',
                            'complete_lineage': False, 'mutable_control_state': 'not_collected',
                            'intake_pre_persistence_loss_recoverable': False,
                            'freshness': 'degraded' if any(s['stale'] or s['status'] != 'ok' or s['cursor_distance'] or s['reconciliation_in_progress'] or s.get('producer_health', {}).get('degraded', False) for s in ss.values()) else 'caught_up_at_last_poll'},
               'absence_means': 'no_matching_projected_facts', 'causal_order_proven': False}
        if COMPONENTS & set(ss): out['component_coverage'] = component_coverage(c)
        if args.status:
            if GATE in ss: out['gate_coverage'] = gate_coverage(c)
            out['fact_count'] = c.execute('SELECT COUNT(*) FROM facts').fetchone()[0]
        else:
            pins = {k: CATALOG_PIN if k == GATE else COMPONENT_PIN if k in COMPONENTS else v['source_id'] for k,v in ss.items()}
            top = c.execute('SELECT COALESCE(MAX(fact_seq),0) FROM facts').fetchone()[0]
            cur = decode_cursor(args.cursor) if args.cursor else None
            if cur:
                require(cur['db'] == db_id and cur['sources'] == pins, 'cursor_source_changed')
                require(cur['selector'] == selector and cur['view'] == args.view, 'cursor_query_changed')
                require(cur['upper'] <= top, 'cursor_snapshot_rewound')
                anchor = c.execute('SELECT fact_id,occurred_at_ms FROM facts WHERE fact_seq=?', (cur['after'][1],)).fetchone()
                require(anchor is not None and anchor[0] == cur['anchor'] and anchor[1] == cur['after'][0], 'cursor_anchor_changed')
            upper = cur['upper'] if cur else top
            if GATE in ss:
                require(cur is None or 'coverage_upper' in cur, 'cursor_coverage_missing')
                out['gate_coverage'] = gate_coverage(c, cur['coverage_upper'] if cur else None)
            source_sql = '('+' OR '.join("(source=?)" if name == GATE or name in COMPONENTS else "(source=? AND source_id=?)" for name in pins)+')'
            base_sql = 'fact_seq<=? AND ' + source_sql
            base_args = [upper] + [item for name,sid in pins.items() for item in ([name] if name == GATE or name in COMPONENTS else [name,sid])]
            key, value = selector
            roots, steps = [], []
            if key in ('request_hash','request_id','edge_transaction_id'):
                # Each source may expose an actually observed request ID. Query exact
                # fields without assuming the Intake queue retained every edge.
                intake_pins = {name: sid for name, sid in pins.items() if name in (LIVE_INTAKE_SOURCE,'inbound_lifecycle','primary_lifecycle')}
                root_sql = 'fact_seq<=? AND ('+' OR '.join('(source=?)' if name in COMPONENTS else '(source=? AND source_id=?)' for name in intake_pins)+')'
                root_args = [upper] + [item for name,sid in intake_pins.items() for item in ([name] if name in COMPONENTS else [name,sid])]
                if key=='edge_transaction_id':
                    # Its exact identity is already supplied. One Primary scan
                    # both proves existence and resolves ALL associated Steps.
                    steps=find_steps(c,upper,pins['primary_ledger'],[value])
                    exists=bool(steps) or c.execute('SELECT 1 FROM facts WHERE '+base_sql+
                        ' AND edge_transaction_id=? LIMIT 1',base_args+[value]).fetchone() is not None
                    roots=[value] if exists else []
                else:
                    rows = c.execute('SELECT DISTINCT edge_transaction_id FROM facts WHERE '+root_sql+
                        ' AND '+key+'=? AND edge_transaction_id IS NOT NULL ORDER BY edge_transaction_id LIMIT ?',
                        root_args+[value,MAX_ROOTS+1]).fetchall()
                    roots = [r[0] for r in rows]
                    require(len(roots)<=MAX_ROOTS, 'too_many_edges_narrow_selector')
                    steps=find_steps(c,upper,pins['primary_ledger'],roots)
                if roots and not steps and GATE not in ss:
                    # No Primary fact references these Edges: Primary projected
                    # rows always have a non-null Step. Do not scan it again.
                    base_sql = root_sql
                    base_args = list(root_args)
                conditions, values = [], []
                if roots:
                    conditions.append('edge_transaction_id IN ('+','.join('?' for _ in roots)+')'); values += roots
                if steps:
                    conditions.append("(source IN ('primary_ledger','primary_gate','primary_lifecycle') AND run_step_id IN ("+','.join('?' for _ in steps)+'))'); values += steps
                selection_sql = '('+' OR '.join(conditions)+')' if conditions else '0'
            else:
                selection_sql = key+'=?'; values = [value]
            view_sql = {'timeline':'1', 'execution':"fact_class='execution'",
                        'control':"substr(fact_type,1,8)='CONTROL_'",
                        'delivery':"(substr(fact_type,1,9)='DELIVERY_' OR substr(fact_type,1,19)='AUTHORIZED_PAYLOAD_' OR fact_type IN ('ATTACHED','DETACHED','CONTROL_DELIVERY_STARTED','CONTROL_DELIVERY_UNCERTAIN','CONTROL_DELIVERED'))"}[args.view]
            where = base_sql+' AND '+selection_sql+' AND '+view_sql
            params = base_args+values
            if cur:
                where += ' AND (occurred_at_ms>? OR (occurred_at_ms=? AND fact_seq>?))'
                params += [cur['after'][0],cur['after'][0],cur['after'][1]]
            rawrows = c.execute('SELECT '+COLUMNS+' FROM facts WHERE '+where+
                                ' ORDER BY occurred_at_ms,fact_seq LIMIT ?', params+[args.limit+1]).fetchall()
            selected = rawrows[:args.limit]
            facts = [project(r, roots, selector) for r in selected]
            next_cursor = None
            if len(rawrows)>args.limit:
                last = selected[-1]
                token = dict(version=1,db=db_id,sources=pins,selector=selector,view=args.view,upper=upper,
                             after=[last['occurred_at_ms'],last['fact_seq']],anchor=last['fact_id'])
                if GATE in ss: token['coverage_upper'] = out['gate_coverage']['snapshot_diagnostic_seq']
                next_cursor = base64.urlsafe_b64encode(canonical(token).encode()).decode()
            out.update(selector={key:value}, view=args.view, snapshot_fact_seq=upper,
                       display_order='occurred_at_ms_then_projection_sequence_not_causality',
                       matched_edges=roots, direct_run_steps=steps, facts=facts, returned=len(facts),
                       has_more=next_cursor is not None, next_cursor=next_cursor)
        c.execute('COMMIT')
    except sqlite3.Error as exc:
        code=getattr(exc,'sqlite_errorcode',0) & 255
        if code==sqlite3.SQLITE_INTERRUPT:
            raise QueryError('query_budget' if time.monotonic()-start >= READ_SECONDS else 'sqlite_interrupted') from None
        category={sqlite3.SQLITE_BUSY:'sqlite_busy',sqlite3.SQLITE_LOCKED:'sqlite_locked',
                  sqlite3.SQLITE_READONLY:'sqlite_readonly',sqlite3.SQLITE_CANTOPEN:'sqlite_cannot_open',
                  sqlite3.SQLITE_CORRUPT:'sqlite_corrupt',sqlite3.SQLITE_NOTADB:'sqlite_not_database',
                  sqlite3.SQLITE_TOOBIG:'sqlite_size_limit'}.get(code,'sqlite_read_failed')
        raise QueryError(category) from None
    finally:
        c.close()
    require(identity(path) == db_id, 'database_replaced')
    require(time.monotonic()-start < READ_SECONDS, 'query_budget')
    require(len(canonical(out).encode()) <= MAX_BODY, 'response_limit_reduce_page')
    return out

def project(row, roots, selector):
    d = dict(row)
    raw = d.pop('metadata_json')
    require(isinstance(raw, str) and len(raw.encode()) <= 32768, 'fact_metadata_size')
    m = json.loads(raw)
    require(isinstance(m,dict), 'fact_metadata_shape')
    if d['source'] == GATE:
        d['details'] = gate_project(d, m)
        d['relationship_to_selector'] = ('direct_edge' if d['edge_transaction_id'] in roots else 'shared_run_step_context' if roots else 'direct_selector')
        return d
    is_ledger = d['source'] == 'primary_ledger'
    is_component = d['source'] in COMPONENTS
    schemas = ('component-lifecycle-fact/1',) if is_component else (('lifecycle-projection/1',) if is_ledger else ('intake-fact/1','intake-fact/2'))
    require(d['schema_version'] in schemas, 'fact_schema')
    require(d['source_authority'] == ('ledger_replica' if is_ledger else 'sideband_observation'), 'fact_authority')
    if is_component:
        require(d['source_component'] + '_lifecycle' == d['source'], 'component_authority')
    fields = m.get('fields') if is_ledger else m
    require(isinstance(fields,dict), 'fact_fields')
    d['details'] = {k:v for k,v in fields.items() if k in DETAIL_KEYS and
                    (v is None or type(v) in (int,bool) or valid_token(v))}
    for k,v in d.items():
        if k == 'details': continue
        require(v is None or type(v) in (int,bool) or valid_token(v), 'fact_value')
    if is_ledger:
        require(valid_token(m.get('event_class')), 'event_class')
        d['original_event_class'] = m['event_class']
        d['classification_authority'] = 'projection_only'
    d['relationship_to_selector'] = ('direct_edge' if d['edge_transaction_id'] in roots
        else 'shared_run_step_context' if roots else 'direct_selector')
    return d

def main(argv=None):
    args = parser().parse_args(argv)
    def timeout(*_):
        raise QueryError('wall_timeout')
    signal.signal(signal.SIGALRM, timeout)
    signal.setitimer(signal.ITIMER_REAL, 3)
    try:
        result = query(os.environ.get('LIFECYCLE_QUERY_DB', DB), args)
        text = canonical(result)
        require(len(text.encode())<=MAX_BODY, 'response_limit_reduce_page')
        print(text)
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        code = str(exc) if isinstance(exc,QueryError) else 'query_unavailable'
        print(canonical({'protocol':PROTOCOL,'error':code,'behavior_authority':False}))
        return 2
    finally:
        signal.setitimer(signal.ITIMER_REAL,0)

if __name__ == '__main__':
    sys.exit(main())
