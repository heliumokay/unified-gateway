"""Read protected archives in place and emit only independent, redacted analysis."""
import hashlib
import os
from pathlib import Path
import re
import stat
from . import archive, wire, responses, transcript, report

VERSION='cd1-evidence-engine/1'
REQUEST_STAGES={'cursor_request','normalized_request','primary_received','primary_request','primary_backend_request'}
RESPONSE_STAGES={'cursor_response','normalized_response','authorized_output','primary_backend_response'}
PAIR={'cursor_response':'cursor_request','normalized_response':'normalized_request',
      'authorized_output':'primary_request','primary_backend_response':'primary_backend_request'}


def read_regular(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size>limit:raise ValueError('diagnostic_file_limit_or_type')
        body=stream.read(limit+1)
        if len(body)>limit:raise ValueError('diagnostic_file_limit_or_type')
        return body


def analyze_archives(rows,objects,key,*,artifact_limit=96,byte_limit=128*1024*1024):
    """No raw-body retention after this call and no re-publication capability.

    These are diagnostic read limits, unrelated to model/output budgets.
    Reaching a limit produces an explicit partial query, never dropped success.
    """
    results=[];private={};catalogs={};used=0
    def pair_key(row,meta,request_stage):
        group=meta.get('capture_group_id')
        # Prefer producer capture group and edge. Published output can lack both
        # while retaining an authenticated transaction reference to its request.
        if isinstance(group,str) and group:return (request_stage,'group',group)
        edge=row.get('edge_transaction_id')
        if isinstance(edge,str) and edge:return (request_stage,'edge',edge)
        tx=row.get('transaction_id')
        if row.get('stage')=='authorized_output' and isinstance(tx,str) and tx:
            return (request_stage,'transaction',tx)
        return None
    for row in rows[:artifact_limit]:
        aid=row.get('artifact_id')
        item={'artifact_id':aid if isinstance(aid,str) and re.fullmatch('[0-9a-f]{32}',aid) else None,
              'stage':wire.token(row.get('stage')),'integrity':{'archive_integrity':'unknown','index_binding':'unknown','issues':[]}}
        results.append(item)
        if item['artifact_id'] is None:
            item['integrity']['issues'].append({'rule_id':'artifact_identity_invalid'});continue
        try:
            raw=read_regular(Path(objects)/(aid+'.gra'),max(0,byte_limit-used));used+=len(raw)
            integrity,body=archive.authenticate(raw,row,key);del raw
            item['integrity']=integrity
        except PermissionError:
            item['integrity']['issues'].append({'rule_id':'artifact_permission_denied'});continue
        except FileNotFoundError:
            item['integrity']['issues'].append({'rule_id':'artifact_file_missing'});continue
        except (OSError,ValueError):
            item['integrity']['issues'].append({'rule_id':'artifact_read_unavailable_or_budget'});continue
        if integrity['index_binding']!='verified':continue
        item['identities']={k:row[k] for k in archive.ID_FIELDS if wire.token(row.get(k))}
        meta=wire.strict_json(row['metadata']) if isinstance(row['metadata'],str) else row['metadata']
        item['capture_group_sha256']=wire.digest(meta.get('capture_group_id')) if meta.get('capture_group_id') else None
        if body is None:continue
        stage=row.get('stage')
        if stage in REQUEST_STAGES:
            summary,catalog=transcript.inspect(body);item['transcript']=summary
            key_for_catalog=pair_key(row,meta,stage)
            if key_for_catalog is not None and catalog is not None:
                catalogs.setdefault(key_for_catalog,[]).append(catalog)
            if stage=='primary_request' and catalog is not None:
                tx=row.get('transaction_id')
                if isinstance(tx,str) and tx:catalogs.setdefault((stage,'transaction',tx),[]).append(catalog)
        elif stage in RESPONSE_STAGES:
            private[aid]=(body,row,meta,item)
    for body,row,meta,item in private.values():
        association_key=pair_key(row,meta,PAIR[row['stage']])
        candidates=catalogs.get(association_key,[])
        unique={wire.digest(v) for v in candidates}
        catalog=candidates[0] if len(unique)==1 else None
        item['catalog_association']='exact_explicit_capture_or_edge' if catalog is not None else ('ambiguous' if candidates else 'not_observed')
        if catalog is not None and association_key[1]=='transaction':
            item['catalog_association']='exact_explicit_transaction'
        stage=row['stage'];ctype=meta.get('content_type');path=meta.get('path')
        # Authenticated metadata either recorded a response type at capture time
        # or it is permanently absent; this is evidence, never inferred later.
        item['content_type_evidence']='present_in_authenticated_metadata' if ctype is not None else 'absent_from_authenticated_metadata'
        item['producer_instance']=row.get('producer_instance')
        full=item['integrity'].get('archive_state')=='complete'
        if stage=='primary_backend_response' and item['integrity'].get('capture_outcome') in ('read_interrupted','buffer_limit','headers_unavailable'):full=False
        def unsupported():
            item['wire']={'protocol_validation':'unknown','issues':[{'rule_id':'response_content_type_not_supported'}]}
            # Labeled body sub-assertion only; never a header proof or a profile guess.
            item['body_format_observation']=wire.body_format_observation(body)
        if stage=='cursor_response' and path=='/v1/responses':
            if ctype not in ('text/event-stream','application/json'):unsupported()
            else:item['wire']=responses.inspect(body,streaming=ctype=='text/event-stream',capture_complete=full,catalog=catalog)
        elif ctype=='application/json':item['wire']=wire.inspect(body,profile='P-JSON-1',capture_complete=full,catalog=catalog)
        elif ctype=='text/event-stream':
            item['wire']=wire.inspect(body,profile='P-BACKEND-1' if stage=='primary_backend_response' else 'P-CHAT-1',capture_complete=full,catalog=catalog)
        else:unsupported()
    return {'artifacts':results,'archive_query_limited':len(rows)>artifact_limit,'encrypted_bytes_read':used,
            'raw_bytes_exported':False,'analysis_version':VERSION}


def redact_snapshot(snap):
    """Must run in owner worker before stdout. Never forward arbitrary metadata."""
    out={k:v for k,v in snap.items() if k!='rows'}
    out['rows']={}
    for table,rows in snap.get('rows',{}).items():
        projected=[]
        for row in rows:
            safe=report.safe_row(row)
            if table in ('collector_cursors','producers'):
                field='state_json' if table=='collector_cursors' else 'status'
                try:value=wire.strict_json(row[field])
                except (KeyError,TypeError,ValueError,UnicodeError,RecursionError):value=None
                safe['source_status_sha256']=wire.digest(value)
                safe['source_health']={}
                if isinstance(value,dict):
                    for k in ('cursor','high_watermark','scan_cursor','last_success_ms','last_reconciled_ms','failures',
                              'dropped','send_errors','queue_bytes','queue_items','observed_at_ms'):
                        if type(value.get(k)) is int and value[k]>=0:safe['source_health'][k]=value[k]
                    for k in ('source_id','source_mode','status','mode','instance'):
                        if wire.token(value.get(k)):safe['source_health'][k]=value[k]
                    observation=value.get('source_observation',{})
                    if isinstance(observation,dict):
                        safe['source_health']['producer_observation']={k:v for k,v in observation.items()
                            if k in ('source_epoch','high_seq','lowest_retained_seq','capacity','capture_incomplete','dropped_lower_bound','counter_semantics')
                            and (type(v) in (int,bool) or wire.token(v))}
                if table=='producers':
                    for k in ('instance','observed_at_ms'):
                        if type(row.get(k)) is int or wire.token(row.get(k)):safe[k]=row[k]
            if table in ('run_events','facts'):
                try:meta=wire.strict_json(row['metadata_json'])
                except (KeyError,TypeError,ValueError,UnicodeError,RecursionError):meta=None
                safe['metadata_sha256']=wire.digest(meta)
                if isinstance(meta,dict):
                    fields=meta.get('fields') if row.get('schema_version')=='lifecycle-projection/1' else meta
                    if isinstance(fields,dict):safe['details']={k:v for k,v in fields.items() if k in report.DETAILS and (v is None or type(v) in (int,bool) or wire.token(v))}
            if table=='component_coverage':
                safe={k:v for k,v in row.items() if k in ('diagnostic_id','source_name','source_id','reason','first_seq','last_seq','observed_at_ms')
                      and (v is None or type(v) is int or wire.token(v))}
            projected.append(safe)
        out['rows'][table]=projected
    return out
