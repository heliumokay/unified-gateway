"""Original Responses input evidence. No lowering or invented call identities."""
import hashlib
from .wire import digest,strict_json,token

def inspect_object(obj):
    r={'dialect':'responses','status':'unknown','tool_calls':[],'tool_results':[],'issues':[],
       'admission':'not_observed','normalization_authority':False}
    catalog=None
    if isinstance(obj.get('tools'),list):
        catalog={}
        for tool in obj['tools']:
            if not isinstance(tool,dict):r['issues'].append('catalog_entry_invalid');continue
            if tool.get('type')=='custom':continue
            if tool.get('type')!='function':r['issues'].append('catalog_type_not_supported');continue
            name=tool.get('name')
            if not isinstance(name,str) or not name:r['issues'].append('catalog_entry_invalid');continue
            if name in catalog:r['issues'].append('catalog_duplicate_name')
            catalog[name]=tool.get('parameters',{})
    r['catalog_sha256']=digest(catalog)
    items=obj.get('input')
    if isinstance(items,str):items=[{'role':'user','content':items}]
    elif isinstance(items,dict):items=[items]
    if not isinstance(items,list):r['issues'].append('input_not_supported');return r,catalog
    last=max((i for i,v in enumerate(items) if isinstance(v,str) or isinstance(v,dict) and
              (v.get('role') in ('user','assistant') or v.get('type') in ('function_call','custom_tool_call','custom_call','message','input_text','text','input_image'))),default=-1)
    calls={}
    for ordinal,item in enumerate(items):
        if isinstance(item,str):continue
        if not isinstance(item,dict):r['issues'].append('input_item_invalid');continue
        kind=item.get('type')
        if item.get('role') or kind in ('message','reasoning','reasoning_item','input_text','text','input_image','image_url'):continue
        if kind not in ('function_call','custom_tool_call','custom_call','function_call_output','custom_tool_call_output','tool_result'):
            r['issues'].append('input_item_type_not_supported');continue
        cid=item.get('call_id')
        if not isinstance(cid,str) or not cid:r['issues'].append('tool_call_identity_missing');continue
        identity={'item_ordinal':ordinal,'id_sha256':digest(cid),'tool_call_id_sha256':hashlib.sha256(cid.encode()).hexdigest()}
        if kind in ('function_call','custom_tool_call','custom_call'):
            name=item.get('name');entry={**identity,'name':token(name),'name_sha256':digest(name),'kind':kind,'parameter_validation':'unknown'}
            if not isinstance(name,str) or not name:r['issues'].append('tool_name_invalid')
            elif kind=='function_call':
                try:
                    args=strict_json(item['arguments'])
                    if not isinstance(args,dict):raise ValueError('arguments_not_object')
                    entry.update(parameter_validation='valid',arguments_sha256=digest(args),action_fingerprint_sha256=digest({'name':name.strip(),'arguments':args}))
                except (KeyError,ValueError,TypeError,UnicodeError,RecursionError):r['issues'].append('transcript_arguments_invalid');entry['parameter_validation']='invalid'
            else:
                value=item.get('input')
                if not isinstance(value,str):r['issues'].append('custom_input_invalid')
                else:entry.update(parameter_validation='not_applicable',input_sha256=digest(value),public_call_fingerprint_sha256=digest({'name':name,'input':value}))
            calls.setdefault(cid,[]).append(entry);r['tool_calls'].append(entry)
        else:
            prior=calls.get(cid,[]);fingerprints={c.get('action_fingerprint_sha256',c.get('public_call_fingerprint_sha256')) for c in prior}
            r['tool_results'].append({**identity,'result_sha256':digest(item.get('output',item.get('content'))),
                'current_frontier_candidate':ordinal>last,
                'transcript_link':'unmapped' if not prior else 'exact_prior_call' if len(fingerprints)==1 and None not in fingerprints else 'ambiguous',
                'prior_call_ordinals':[c['item_ordinal'] for c in prior],
                'action_fingerprint_sha256':prior[0].get('action_fingerprint_sha256') if len(fingerprints)==1 else None,
                'authorization_check':'not_observed','execution_outcome':'unknown','value_boundary':'original_responses_input'})
    r['status']='unknown' if any(v.endswith('not_supported') for v in r['issues']) else 'invalid' if r['issues'] else 'observed'
    return r,catalog
