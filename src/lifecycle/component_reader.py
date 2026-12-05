"""Bounded loopback component facts; shares only the existing export credential."""
import hashlib
import http.client
import json
import re
from urllib.parse import urlencode
from shared.lifecycle_observation import SCHEMA,PROTOCOL,KINDS,IDS,DETAILS,canonical
MAX_BODY=512*1024


def checked(page,component,query):
    if type(page) is not dict or page.get('protocol')!=PROTOCOL:raise ValueError('component_protocol')
    if page.get('error') in ('reader_busy','source_unavailable','invalid_query'):
        if set(page)!={'protocol','error'}:raise ValueError('component_error_shape')
        return page
    source=page.get('source')
    required={'source_component','source_id','source_epoch','high_seq','lowest_retained_seq','capacity','capture_incomplete','dropped_lower_bound','counter_semantics','source_authority'}
    if type(source) is not dict or set(source)!=required or source['source_component']!=component or source['source_authority']!='sideband_observation':raise ValueError('component_source')
    epoch=source['source_epoch']
    if type(epoch) is not str or not re.fullmatch('[0-9a-f]{32}',epoch):raise ValueError('component_epoch')
    expected=hashlib.sha256(('component-lifecycle/1:'+component+':'+epoch).encode()).hexdigest()
    if source['source_id']!=expected:raise ValueError('component_source_binding')
    if any(type(source[k]) is not int or source[k]<0 for k in ('high_seq','lowest_retained_seq','capacity','dropped_lower_bound')) or not 1<=source['capacity']<=4096:raise ValueError('component_counters')
    if source['lowest_retained_seq']!=max(1,source['high_seq']-source['capacity']+1) or type(source['capture_incomplete']) is not bool or source['counter_semantics']!='lower_bound':raise ValueError('component_watermark')
    if 'error' in page:
        code=page['error']
        if set(page)!={'protocol','error','source'} or code not in ('epoch_changed','cursor_ahead','window_expired'):raise ValueError('component_error')
        if code=='epoch_changed' and (query['epoch'] is None or query['epoch']==epoch):raise ValueError('component_false_epoch_change')
        if code=='cursor_ahead' and query['after']<=source['high_seq']:raise ValueError('component_false_ahead')
        if code=='window_expired' and query['after']>=source['lowest_retained_seq']-1:raise ValueError('component_false_gap')
        return page
    if set(page)!={'protocol','source','after_seq','through_seq','next_seq','rows'} or page['after_seq']!=query['after'] or query['epoch'] not in (None,epoch):raise ValueError('component_query_binding')
    rows=page['rows']
    if type(rows) is not list or len(rows)>query['limit'] or page['through_seq']!=source['high_seq']:raise ValueError('component_page')
    if len(rows)!=min(query['limit'],source['high_seq']-query['after']):raise ValueError('component_page_gap')
    for seq,row in enumerate(rows,query['after']+1):
        required_row={'schema_version','source_component','source_id','source_epoch','sequence','occurred_at_ms','fact_type','source_authority','source_sha256'}
        if type(row) is not dict or not required_row<=set(row) or set(row)-required_row-set(IDS)-DETAILS:raise ValueError('component_row_shape')
        if row['schema_version']!=SCHEMA or row['source_component']!=component or row['source_id']!=expected or row['source_epoch']!=epoch or (type(row['sequence']) is not int or row['sequence']!=seq) or row['fact_type'] not in KINDS[component] or row['source_authority']!='sideband_observation':raise ValueError('component_row_binding')
        if type(row['occurred_at_ms']) is not int or row['occurred_at_ms']<0:raise ValueError('component_timestamp')
        if any(v is not None and type(v) not in (str,int,bool) for v in row.values()) or any(type(v) is str and len(v)>128 for v in row.values()):raise ValueError('component_row_scalar')
        for k,v in row.items():
            if k in IDS and v is not None and (type(v) is not str or not re.fullmatch('[A-Za-z0-9._:/+-]{1,128}',v)):raise ValueError('component_row_identifier')
            if k in DETAILS:
                if type(v) is str and not re.fullmatch('[A-Za-z0-9._:/+-]{1,128}',v):raise ValueError('component_row_detail')
                if type(v) is int and v<0:raise ValueError('component_row_detail')
                if (k.endswith('_sha256') or k=='request_hash') and v is not None and (type(v) is not str or not re.fullmatch('[0-9a-f]{64}',v)):raise ValueError('component_row_hash')
        if hashlib.sha256(canonical({k:v for k,v in row.items() if k!='source_sha256'})).hexdigest()!=row['source_sha256']:raise ValueError('component_row_digest')
    if type(page['next_seq']) is not int or page['next_seq']!=(rows[-1]['sequence'] if rows else query['after']):raise ValueError('component_next_cursor')
    return page


def query_for(state):return {'epoch':state.get('component_epoch'),'after':state.get('cursor',0),'limit':64}


def read_component(config,after,anchor):
    component=config['component'];query=config['_component_query']
    if component not in KINDS or config['name']!=component+'_lifecycle' or query['after']!=after:raise ValueError('component_config')
    port=config['port']
    if type(port) is not int or not 1<=port<=65535:raise ValueError('component_port')
    with open(config['token_file'],'rb') as f:token=f.read(130).strip().decode('ascii')
    if not re.fullmatch('[0-9a-f]{64}',token):raise ValueError('token_shape')
    connection=http.client.HTTPConnection('127.0.0.1',port,timeout=1)
    try:
        target='/admin/component-lifecycle?'+urlencode({k:v for k,v in query.items() if v is not None})
        connection.request('GET',target,headers={'Authorization':'Bearer '+token,'Connection':'close'})
        reply=connection.getresponse();raw=reply.read(MAX_BODY+1)
        if len(raw)>MAX_BODY:raise ValueError('component_body_budget')
        def pairs(items):
            out={}
            for k,v in items:
                if k in out:raise ValueError('duplicate_json_key')
                out[k]=v
            return out
        def invalid(_):raise ValueError('nonfinite_json')
        page=checked(json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid),component,query)
        expected={'epoch_changed':409,'window_expired':409,'cursor_ahead':409,'reader_busy':503,'source_unavailable':503,'invalid_query':400}.get(page.get('error'),200)
        if reply.status!=expected:raise ValueError('component_status_mismatch')
        return page
    finally:connection.close()
