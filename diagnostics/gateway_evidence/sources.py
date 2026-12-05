"""Bounded read-only snapshots from existing stores; never create schemas."""
import os
from pathlib import Path
import sqlite3
import time
from .wire import digest

VERSION = 'cd1-readonly-sources/1'
TABLES = {
    'archive': {'artifacts': {'artifact_id','role','stage','metadata','state','footer','file_sha256','producer_instance','bytes','sha256','request_id','edge_transaction_id','transaction_id','run_step_id'},
                'producers': {'role','instance','observed_at_ms','status'}},
    'ledger': {'run_steps': {'run_step_id','agent_run_id','execution_state','candidate_hash'},
               'attachments': {'run_step_id','attachment_id','edge_transaction_id','attachment_epoch','state'},
               'run_events': {'run_step_id','event_offset','event_type','event_class','metadata_json'},
               'delivery_records': {'run_step_id','candidate_hash','delivery_state','expires_at_ms'},
               'agent_runs': {'agent_run_id','state'}},
    'metadata': {'facts': {'fact_seq','fact_id','source','source_id','source_authority','fact_type','schema_version','edge_transaction_id','request_id','run_step_id','metadata_json'},
                 'collector_cursors': {'source','state_json'}},
}
SELECTORS = {'request_id','edge_transaction_id','run_step_id','transaction_id','artifact_id','external_reference'}
RELATIONS = {'edge_transaction_id','run_step_id','transaction_id','agent_run_id'}
OPTIONAL={'metadata':{'component_coverage':{'diagnostic_id','source_name','source_id','reason','first_seq','last_seq','observed_at_ms'}}}


def snapshot(path, source, selectors, *, limit=2000, seconds=5, owner_uid=None):
    """Private rows return only to in-process redactor/authenticator.

    One SQLite snapshot per store. No immutable=1: live WAL must be observed.
    Root is always refused. owner_uid is fixed by the production launcher.
    """
    if source not in TABLES or not isinstance(selectors,dict) or not set(selectors)<=SELECTORS|RELATIONS:
        raise ValueError('invalid_snapshot_query')
    if type(limit) is not int or not 1 <= limit <= 10000: raise ValueError('snapshot_limit_invalid')
    if os.geteuid()==0 or (owner_uid is not None and os.geteuid()!=owner_uid): raise PermissionError('source_owner_uid_required')
    out={'source':source,'reader_version':VERSION,'status':'unknown','rows':{},'issues':[],
         'atomic_across_sources':False,'query_selector_sha256':digest(selectors),'started_at_ms':int(time.time()*1000)}
    path=Path(path).absolute()
    try:
        if any(p.is_symlink() for p in (path, *path.parents)) or not path.is_file(): raise FileNotFoundError('source_missing_or_symlink')
        stat_before=path.stat()
        if owner_uid is not None and stat_before.st_uid!=owner_uid: raise PermissionError('source_owner_mismatch')
        connection=sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=.5)
    except PermissionError:
        out['issues'].append('source_permission_denied'); return out
    except (OSError,sqlite3.Error):
        out['issues'].append('source_unavailable'); return out
    connection.row_factory=sqlite3.Row
    deadline=time.monotonic()+seconds
    connection.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
    try:
        connection.execute('PRAGMA query_only=ON')
        if connection.execute('PRAGMA query_only').fetchone()[0] != 1:
            raise sqlite3.OperationalError('query_only_required')
        connection.execute('BEGIN')
        out['schema_version']=connection.execute('PRAGMA user_version').fetchone()[0]
        out['source_identity']=digest([stat_before.st_dev,stat_before.st_ino])
        columns={}
        for table,required in TABLES[source].items():
            cols={r['name'] for r in connection.execute('PRAGMA table_info('+table+')')}
            if not required<=cols:
                out['issues'].append('source_schema_not_supported:'+table);return out
            columns[table]=cols
        anchors={k:set(v) for k,v in selectors.items() if k!='external_reference'}
        if any(not isinstance(v,(list,tuple,set)) or any(not isinstance(x,str) for x in v) or len(v)>64 for v in selectors.values()):
            raise ValueError('invalid_snapshot_selector_values')
        # Each round expands only explicit stored relationships, never request hash/time.
        seen={table:{} for table in TABLES[source]}
        relation_complete=False
        for _ in range(8):
            before={k:frozenset(v) for k,v in anchors.items()}
            for table in TABLES[source]:
                if table in ('producers','collector_cursors'):continue
                terms,params=[],[]
                for field,values in sorted(anchors.items()):
                    if values and field in columns[table]:
                        terms.append(field+' IN ('+','.join('?' for _ in values)+')');params.extend(sorted(values))
                if not terms:continue
                rows=connection.execute('SELECT * FROM '+table+' WHERE '+' OR '.join(terms)+' LIMIT ?',(*params,limit+1)).fetchall()
                if len(rows)>limit:out['issues'].append('row_limit_reached:'+table)
                for row in rows[:limit]:
                    obj=dict(row);key=digest(obj)
                    if key in seen[table]:continue
                    if len(seen[table])>=limit:
                        out['issues'].append('row_limit_reached:'+table);break
                    seen[table][key]=obj
                    for field in RELATIONS & columns[table]:
                        value=obj.get(field)
                        if not isinstance(value,str) or not value:continue
                        values=anchors.setdefault(field,set())
                        if len(values)>=64 and value not in values:
                            out['issues'].append('relation_limit_reached');continue
                        values.add(value)
            if before=={k:frozenset(v) for k,v in anchors.items()}:
                relation_complete=True;break
        if not relation_complete:out['issues'].append('relation_round_limit_reached')
        for table in TABLES[source]:
            if table in ('producers','collector_cursors'):
                rows=connection.execute('SELECT * FROM '+table+' LIMIT ?', (limit+1,)).fetchall()
                if len(rows)>limit:out['issues'].append('row_limit_reached:'+table)
                out['rows'][table]=[dict(r) for r in rows[:limit]]
            else:out['rows'][table]=list(seen[table].values())
        out['row_counts']={k:len(v) for k,v in out['rows'].items()}
        out['optional_tables']={}
        for table,required in OPTIONAL.get(source,{}).items():
            cols={r['name'] for r in connection.execute('PRAGMA table_info('+table+')')}
            out['optional_tables'][table]='not_observed' if not cols else 'not_supported'
            if not required<=cols:continue
            optional_rows=connection.execute('SELECT '+','.join(sorted(required))+' FROM '+table+' ORDER BY observed_at_ms DESC LIMIT ?', (limit+1,)).fetchall()
            if len(optional_rows)>limit:out['issues'].append('row_limit_reached:'+table)
            out['rows'][table]=[dict(r) for r in optional_rows[:limit]]
            out['row_counts'][table]=len(out['rows'][table]);out['optional_tables'][table]='observed'
        if source=='metadata':out['watermark']={'fact_seq':connection.execute('SELECT COALESCE(MAX(fact_seq),0) FROM facts').fetchone()[0]}
        elif source=='ledger':out['watermark']={'per_step_event_offsets':{s:max(r['event_offset'] for r in out['rows']['run_events'] if r['run_step_id']==s) for s in {r['run_step_id'] for r in out['rows']['run_events']}}}
        else:out['watermark']={'artifact_count_at_read':connection.execute('SELECT COUNT(*) FROM artifacts').fetchone()[0]}
        after=path.stat()
        if (after.st_dev,after.st_ino)!=(stat_before.st_dev,stat_before.st_ino):out['issues'].append('source_replaced_during_read')
        out['snapshot_sha256']=digest(out['rows'])
        out['status']='partial' if out['issues'] else 'observed'
    except sqlite3.Error:
        out['issues'].append('source_query_unavailable_or_budget');out['status']='unknown';out['rows']={}
    finally:
        connection.close();out['finished_at_ms']=int(time.time()*1000)
    out['issues']=sorted(set(out['issues']))
    return out
