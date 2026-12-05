"""Read-only Gate history projection and a fixed coverage snapshot."""
import hashlib
import json
from gate_contract import checked_row, integer, HASH, EPOCH

NAME = 'primary_gate'
CATALOG_PIN = hashlib.sha256(b'gate-history-catalog/1').hexdigest()
REASONS = frozenset(('window_expired','epoch_unread_tail','epoch_unknown_tail',
                    'before_first_observation_unknown','capture_incomplete','instance_invalid'))
LOSS = frozenset(('window_expired','epoch_unread_tail','capture_incomplete','instance_invalid'))
UNKNOWN = frozenset(('epoch_unknown_tail','before_first_observation_unknown'))


def require(ok):
    if not ok: raise ValueError('gate_history_invalid')


def source_id(epoch):
    require(type(epoch) is str and EPOCH.fullmatch(epoch) is not None)
    return hashlib.sha256(b'gate-observation-source/1:'+epoch.encode()).hexdigest()


def source(state, now):
    sid, epoch = state.get('source_id'), state.get('gate_epoch')
    require((sid is None and epoch is None) or sid == source_id(epoch))
    require(state.get('source_mode') == 'ephemeral' and state.get('mode') == 'tail')
    require(state.get('status') in ('ok','unavailable','new'))
    keys = ('cursor','high_watermark','last_success_ms','last_reconciled_ms','failures')
    require(all(integer(state.get(k)) for k in keys))
    require(state['cursor'] <= state['high_watermark'] and state['last_reconciled_ms'] == 0)
    age = max(0, now-state['last_success_ms']) if state['last_success_ms'] else None
    return dict({k:state[k] for k in keys}, source_id=sid, source_epoch=epoch,
        source_mode='ephemeral', status=state['status'], reconciliation_in_progress=False,
        last_success_age_ms=age, cursor_distance=state['high_watermark']-state['cursor'],
        stale=age is None or age>30000)


def coverage(c, upper=None):
    top = c.execute('SELECT COALESCE(MAX(diagnostic_seq),0) FROM gate_coverage').fetchone()[0]
    require(upper is None or integer(upper) and upper <= top)
    upper = top if upper is None else upper
    grouped = c.execute('SELECT reason,COUNT(*) FROM gate_coverage WHERE diagnostic_seq<=? GROUP BY reason', (upper,)).fetchall()
    counts = dict(grouped); require(set(counts) <= REASONS)
    latest = [dict(r) for r in c.execute('SELECT diagnostic_seq,source_id,reason,first_seq,last_seq,observed_at_ms FROM gate_coverage WHERE diagnostic_seq<=? ORDER BY diagnostic_seq DESC LIMIT 20', (upper,))]
    result = dict(snapshot_diagnostic_seq=upper, diagnostic_count=sum(counts.values()),
        reason_counts=counts, latest=latest, older_diagnostics_omitted=sum(counts.values())>len(latest),
        known_loss=bool(set(counts)&LOSS), unknown_intervals=bool(set(counts)&UNKNOWN), complete=False)
    validate_coverage(result)
    return result


def validate_coverage(v):
    require(type(v) is dict and set(v) == {'snapshot_diagnostic_seq','diagnostic_count','reason_counts','latest',
            'older_diagnostics_omitted','known_loss','unknown_intervals','complete'})
    require(integer(v['snapshot_diagnostic_seq']) and integer(v['diagnostic_count']))
    counts = v['reason_counts']
    require(type(counts) is dict and set(counts)<=REASONS and all(integer(n) and n>0 for n in counts.values()))
    require(sum(counts.values()) == v['diagnostic_count'])
    require(type(v['latest']) is list and len(v['latest'])==min(20,v['diagnostic_count']))
    previous = v['snapshot_diagnostic_seq']+1
    for d in v['latest']:
        require(type(d) is dict and set(d)=={'diagnostic_seq','source_id','reason','first_seq','last_seq','observed_at_ms'})
        require(integer(d['diagnostic_seq']) and 0<d['diagnostic_seq']<previous and integer(d['observed_at_ms']))
        require(type(d['source_id']) is str and HASH.fullmatch(d['source_id']) is not None and d['reason'] in counts)
        require((d['reason'] in ('window_expired','epoch_unread_tail') and integer(d['first_seq']) and integer(d['last_seq']) and 0<d['first_seq']<=d['last_seq']) or
                (d['reason'] not in ('window_expired','epoch_unread_tail') and d['first_seq'] is None and d['last_seq'] is None))
        previous=d['diagnostic_seq']
    for key,expected in [('older_diagnostics_omitted',v['diagnostic_count']>len(v['latest'])),
                         ('known_loss',bool(set(counts)&LOSS)),('unknown_intervals',bool(set(counts)&UNKNOWN)),('complete',False)]:
        require(type(v[key]) is bool and v[key] == expected)


def project(fact, raw):
    checked_row(raw, raw.get('source_epoch'), fact['source_rowid'])
    require(fact['source_id'] == source_id(raw['source_epoch']))
    require(fact['source_sha256'] == raw['source_sha256'] and fact['occurred_at_ms'] == raw['captured_at_ms'])
    require(fact['source_authority']=='semantic_evidence' and fact['source_component']==NAME
            and fact['fact_class']=='review' and fact['fact_type']=='GATE_CANDIDATE_OBSERVED'
            and fact['schema_version']=='gate-observation/1' and fact['payload_sha256']==raw['candidate_sha256'])
    for k in ('edge_transaction_id','agent_run_id','run_step_id','attachment_id','attachment_epoch'):
        require(fact[k] == raw[k])
    require(all(fact[k] is None for k in ('request_id','request_id_origin','request_hash','ledger_event_offset')))
    return dict(raw)
