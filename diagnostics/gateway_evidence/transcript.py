"""Read request tool references independently; linkage is not admission authority."""
import hashlib
from .wire import strict_json, digest, token

VERSION = 'cd1-reference-transcript/1'


def inspect(raw):
    r={'verifier_version':VERSION,'body_sha256':hashlib.sha256(raw).hexdigest(),
       'status':'unknown','dialect':'unknown','tool_calls':[],'tool_results':[],
       'issues':[],'admission':'not_observed'}
    try:obj=strict_json(raw.decode('utf-8-sig'))
    except (ValueError,UnicodeError,TypeError,RecursionError):r['issues'].append('request_json_invalid');return r,None
    if not isinstance(obj,dict):r['issues'].append('request_not_object');return r,None
    if 'messages' not in obj:
        if 'input' in obj:
            from .responses_request import inspect_object
            view,catalog=inspect_object(obj)
            return {**r,**view},catalog
        r['dialect']='responses' if 'input' in obj else 'unknown'
        r['issues'].append('request_dialect_not_supported');return r,None
    messages=obj['messages'];r['dialect']='chat'
    if not isinstance(messages,list):r['issues'].append('messages_not_array');return r,None
    catalog={}
    if isinstance(obj.get('tools'),list):
        for t in obj['tools']:
            if not isinstance(t,dict) or t.get('type','function')!='function':continue
            fn=t.get('function')
            if not isinstance(fn,dict) or not isinstance(fn.get('name'),str):r['issues'].append('catalog_entry_invalid');continue
            if fn['name'] in catalog:r['issues'].append('catalog_duplicate_name')
            catalog[fn['name']]=fn.get('parameters',{})
    else:catalog=None
    r['catalog_sha256']=digest(catalog)
    # Report every occurrence; never overwrite an earlier conflicting call ID.
    calls={}
    conversational=[i for i,m in enumerate(messages) if isinstance(m,dict) and m.get('role') in ('assistant','user')]
    last_conversational=max(conversational,default=-1)
    for ordinal,m in enumerate(messages):
        if not isinstance(m,dict):r['issues'].append('message_not_object');continue
        if m.get('role')=='assistant':
            raw_calls=m.get('tool_calls',[])
            if not isinstance(raw_calls,list):r['issues'].append('tool_calls_not_array');continue
            for call in raw_calls:
                if not isinstance(call,dict):r['issues'].append('tool_call_not_object');continue
                cid=call.get('id');fn=call.get('function')
                if not isinstance(cid,str) or not cid or not isinstance(fn,dict) or not isinstance(fn.get('name'),str):
                    r['issues'].append('tool_call_identity_invalid');continue
                summary={'message_ordinal':ordinal,'id_sha256':digest(cid),'tool_call_id_sha256':hashlib.sha256(cid.encode()).hexdigest(),'name':token(fn['name']),
                         'name_sha256':digest(fn['name']),'parameter_validation':'unknown'}
                try:
                    args=strict_json(fn['arguments']) if isinstance(fn.get('arguments'),str) else fn.get('arguments')
                    if not isinstance(args,dict):raise ValueError('arguments_not_object')
                    summary.update(parameter_validation='valid',arguments_sha256=digest(args),
                                   action_fingerprint_sha256=digest({'name':fn['name'].strip(),'arguments':args}))
                except (ValueError,TypeError,UnicodeError,RecursionError):
                    summary['parameter_validation']='invalid';r['issues'].append('transcript_arguments_invalid')
                calls.setdefault(cid,[]).append(summary);r['tool_calls'].append(summary)
        elif m.get('role')=='tool':
            cid=m.get('tool_call_id')
            if not isinstance(cid,str) or not cid:r['issues'].append('tool_result_id_invalid');continue
            preceding=calls.get(cid,[])
            unique={c.get('action_fingerprint_sha256') for c in preceding}
            r['tool_results'].append({'message_ordinal':ordinal,'id_sha256':digest(cid),'tool_call_id_sha256':hashlib.sha256(cid.encode()).hexdigest(),
                'result_sha256':digest(m.get('content')),'current_frontier_candidate':ordinal>last_conversational,
                'transcript_link':'unmapped' if not preceding else ('ambiguous' if len(unique)!=1 or None in unique else 'exact_prior_call'),
                'prior_call_ordinals':[c['message_ordinal'] for c in preceding],
                'action_fingerprint_sha256':next(iter(unique)) if len(unique)==1 else None,
                'authorization_check':'not_observed','execution_outcome':'unknown'})
    r['status']='invalid' if r['issues'] else 'observed'
    return r,catalog
