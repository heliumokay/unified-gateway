"""Gate facts and coverage commit with their cursor in the metadata writer only."""
import time
from gate_contract import HEADER, MAX_BODY, canonical, checked_page
from gate_reader import query_for
from run_event_export import digest, canonical as text_json

NAME = 'primary_gate'
SCHEMA = '''
CREATE TABLE IF NOT EXISTS gate_epochs (
 source_id TEXT PRIMARY KEY, source_epoch TEXT NOT NULL UNIQUE, first_seen_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS gate_coverage (
 diagnostic_seq INTEGER PRIMARY KEY, diagnostic_id TEXT NOT NULL UNIQUE,
 source_id TEXT NOT NULL, reason TEXT NOT NULL,
 first_seq INTEGER, last_seq INTEGER, observed_at_ms INTEGER NOT NULL
);
'''


class GateProjectionError(ValueError):
    pass


def require(ok, code):
    if not ok: raise GateProjectionError(code)


class GateStore:
    def __init__(self, store):
        self.store, self.c = store, store.c
        self.c.executescript(SCHEMA)

    def diagnostic(self, sid, reason, now, first=None, last=None):
        key = digest([sid, reason, first, last])
        self.c.execute('INSERT OR IGNORE INTO gate_coverage(diagnostic_id,source_id,reason,first_seq,last_seq,observed_at_ms) VALUES(?,?,?,?,?,?)',
                       (key, sid, reason, first, last, now))

    def adopt(self, state, header, now):
        sid = header['source_id']
        if state['source_id'] == sid:
            require(state['gate_epoch'] == header['source_epoch'], 'gate_epoch_binding')
            require(header['high_seq'] >= state.get('high_watermark', 0), 'gate_source_rewound')
            return
        require(self.c.execute('SELECT 1 FROM gate_epochs WHERE source_id=?', (sid,)).fetchone() is None,
                'gate_retired_epoch_returned')
        old = state['source_id']
        if old is not None:
            if state['cursor'] < state['high_watermark']:
                self.diagnostic(old, 'epoch_unread_tail', now, state['cursor']+1, state['high_watermark'])
            self.diagnostic(old, 'epoch_unknown_tail', now)
        else:
            self.diagnostic(sid, 'before_first_observation_unknown', now)
        self.c.execute('INSERT INTO gate_epochs VALUES(?,?,?)', (sid, header['source_epoch'], now))
        state.update(source_id=sid, gate_epoch=header['source_epoch'], cursor=0, anchor=None,
                     gate_through=None, high_watermark=0)

    def apply(self, page, *, now_ms=None):
        now = int(time.time()*1000) if now_ms is None else now_ms
        state = self.store.state(NAME)
        query = query_for(state)
        require(len(canonical(page)) <= MAX_BODY, 'gate_page_budget')
        status = checked_page(page, query)
        header = page.get('diagnostic') if status != 200 else {k:page[k] for k in HEADER}
        # An error descriptor can expose a permanent capture gap, but never
        # counts as successful fact collection or clears failure timestamps.
        try:
            self.c.execute('BEGIN IMMEDIATE')
            if header is not None:
                self.adopt(state, header, now)
                state['high_watermark'] = header['high_seq']
                if header['capture_incomplete']:
                    self.diagnostic(state['source_id'], 'capture_incomplete', now)
                if header['instance_invalid']:
                    self.diagnostic(state['source_id'], 'instance_invalid', now)
            if status == 200:
                for row in page['rows']:
                    key = text_json([row['seq']])
                    fact = dict(fact_class='review', fact_type='GATE_CANDIDATE_OBSERVED',
                        source_component=NAME, source_authority='semantic_evidence',
                        occurred_at_ms=row['captured_at_ms'], payload_sha256=row['candidate_sha256'],
                        metadata_json=text_json(row), schema_version='gate-observation/1')
                    for field in ('edge_transaction_id','agent_run_id','run_step_id','attachment_id','attachment_epoch'):
                        fact[field] = row[field]
                    projected = digest(fact)
                    prior = self.c.execute('SELECT source_sha256,projection_sha256 FROM facts WHERE source=? AND source_id=? AND source_rowid=?',
                                          (NAME, state['source_id'], row['seq'])).fetchone()
                    if prior:
                        require(tuple(prior) == (row['source_sha256'], projected), 'gate_fact_conflict')
                        state['duplicates_skipped'] += 1
                    else:
                        values = dict(fact, fact_id=digest([NAME,state['source_id'],key]), source=NAME,
                            source_id=state['source_id'], source_rowid=row['seq'], idempotency_key=key,
                            source_sha256=row['source_sha256'], projection_sha256=projected, recorded_at_ms=now)
                        self.c.execute('INSERT INTO facts('+','.join(values)+') VALUES('+','.join('?' for _ in values)+')',tuple(values.values()))
                        state['facts_written'] += 1
                state.update(cursor=page['next_seq'], anchor=page['next_anchor'],
                    gate_through=page['through_seq'] if page['next_seq'] < page['through_seq'] else None,
                    last_success_ms=now, status='ok', last_error=None)
                state['pages'] += 1
            else:
                code = page['error']
                if code == 'window_expired':
                    require(header is not None and state['cursor']+1 < header['lowest_retained_seq'], 'gate_gap_descriptor')
                    self.diagnostic(state['source_id'], 'window_expired', now, state['cursor']+1, header['lowest_retained_seq']-1)
                    state.update(cursor=header['lowest_retained_seq']-1, anchor=None, gate_through=None)
                # epoch_changed already adopted a fresh cursor; no old anchor or
                # through boundary may carry into a different process instance.
                state.update(status='unavailable', last_error='gate_'+code)
                state['failures'] += 1
            state.update(mode='tail', next_lane='tail', retry_lane=None,
                         source_mode='ephemeral', last_reconciled_ms=0)
            state.setdefault('high_watermark', 0)
            self.store.save(NAME, state)
            self.c.execute('COMMIT')
        except BaseException:
            if self.c.in_transaction: self.c.execute('ROLLBACK')
            raise
        return state
