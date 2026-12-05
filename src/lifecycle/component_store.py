"""Component sideband projection inside the existing Metadata single writer."""
import hashlib
import time
from component_reader import checked,query_for
from shared.lifecycle_observation import canonical,IDS
from run_event_export import canonical as text_json,digest

SCHEMA='''CREATE TABLE IF NOT EXISTS component_epochs (
 source_name TEXT NOT NULL, source_id TEXT NOT NULL, source_epoch TEXT NOT NULL, first_seen_ms INTEGER NOT NULL,
 PRIMARY KEY(source_name,source_id));
CREATE TABLE IF NOT EXISTS component_coverage (
 diagnostic_id TEXT PRIMARY KEY, source_name TEXT NOT NULL, source_id TEXT NOT NULL,
 reason TEXT NOT NULL, first_seq INTEGER, last_seq INTEGER, observed_at_ms INTEGER NOT NULL);'''

class ComponentStore:
    def __init__(self,store):self.store=store;self.c=store.c;self.c.executescript(SCHEMA)
    def gap(self,name,sid,reason,now,first=None,last=None):
        self.c.execute('INSERT OR IGNORE INTO component_coverage VALUES(?,?,?,?,?,?,?)',(digest([name,sid,reason,first,last]),name,sid,reason,first,last,now))
    def apply(self,name,component,page,now_ms=None):
        if name!=component+'_lifecycle':raise ValueError('component_name')
        now=int(time.time()*1000) if now_ms is None else now_ms
        state=self.store.state(name);checked(page,component,query_for(state))
        source=page.get('source')
        try:
            self.c.execute('BEGIN IMMEDIATE')
            if source:
                sid=source['source_id'];previous=state.get('source_id')
                if previous!=sid:
                    if self.c.execute('SELECT 1 FROM component_epochs WHERE source_name=? AND source_id=?',(name,sid)).fetchone():raise ValueError('retired_component_epoch_returned')
                    if previous:
                        self.gap(name,previous,'epoch_unknown_tail',now)
                        if state['cursor']<state.get('high_watermark',0):self.gap(name,previous,'epoch_unread_tail',now,state['cursor']+1,state['high_watermark'])
                    else:self.gap(name,sid,'before_first_observation_unknown',now)
                    self.c.execute('INSERT INTO component_epochs VALUES(?,?,?,?)',(name,sid,source['source_epoch'],now))
                    state.update(source_id=sid,component_epoch=source['source_epoch'],cursor=0,anchor=None)
                elif source['high_seq']<state.get('high_watermark',0):raise ValueError('component_source_rewound')
                state['high_watermark']=source['high_seq'];state['source_observation']=source
                if source['capture_incomplete']:self.gap(name,sid,'capture_incomplete',now)
            if 'error' in page:
                code=page['error']
                if code=='window_expired':
                    self.gap(name,state['source_id'],'window_expired',now,state['cursor']+1,source['lowest_retained_seq']-1)
                    state['cursor']=source['lowest_retained_seq']-1
                state.update(status='unavailable',last_error=code,failures=state['failures']+1)
            else:
                for row in page['rows']:
                    key=text_json([row['sequence']]);meta=dict(row)
                    fact={'fact_class':'observation','fact_type':row['fact_type'],'source_component':component,
                          'source_authority':'sideband_observation','occurred_at_ms':row['occurred_at_ms'],
                          'metadata_json':text_json(meta),'schema_version':row['schema_version']}
                    fact.update({k:row.get(k) for k in IDS if k in ('edge_transaction_id','request_id','run_step_id','agent_run_id','attachment_id')})
                    values={**fact,'fact_id':digest([name,row['source_id'],key]),'source':name,'source_id':row['source_id'],
                            'source_rowid':row['sequence'],'idempotency_key':key,'source_sha256':row['source_sha256'],
                            'projection_sha256':digest(fact),'recorded_at_ms':now}
                    prior=self.c.execute('SELECT source_sha256,projection_sha256 FROM facts WHERE source=? AND source_id=? AND source_rowid=?',(name,row['source_id'],row['sequence'])).fetchone()
                    if prior:
                        if tuple(prior)!=(values['source_sha256'],values['projection_sha256']):raise ValueError('component_fact_conflict')
                        state['duplicates_skipped']+=1
                    else:
                        self.c.execute('INSERT INTO facts('+','.join(values)+') VALUES('+','.join('?' for _ in values)+')',tuple(values.values()));state['facts_written']+=1
                state.update(cursor=page['next_seq'],anchor=None,last_success_ms=now,status='ok',last_error=None,pages=state['pages']+1)
            state.update(mode='tail',next_lane='tail',retry_lane=None,source_mode='ephemeral',last_reconciled_ms=0)
            self.store.save(name,state);self.c.execute('COMMIT')
        except BaseException:
            if self.c.in_transaction:self.c.execute('ROLLBACK')
            raise
        return state
