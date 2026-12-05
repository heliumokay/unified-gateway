"""Bounded AwaitShell protocol projection; never schedules or grants authority.

Only the two counters in the captured running-status grammar are volatile.
All other bytes, including the output path, block metadata and pattern, bind the
observation. Original payloads remain archived unchanged by the controller.
"""
import copy
import hashlib
import json
import re

POLICY = 'await-shell-running-observation/1'
PATTERN = re.compile(r'\ATask still running after ([0-9]{1,16})ms\.\.\.(?: Pattern matched: [^\r\n]{1,1024})?\noutput_file_path: [^\r\n]{1,4096}\noutput_length: ([0-9]{1,16})\Z')

def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()

def parse(content):
    if isinstance(content,str): text=content
    elif (isinstance(content,list) and len(content)==1 and isinstance(content[0],dict)
          and content[0].get('type')=='text' and isinstance(content[0].get('text'),str)):
        text=content[0]['text']
    else:return None
    if len(text.encode())>8192:return None
    m=PATTERN.fullmatch(text)
    if m is None or any(str(int(m[i])) != m[i] for i in (1,2)):return None
    def replace(elapsed,length):
        new=text[:m.start(1)]+str(elapsed)+text[m.end(1):m.start(2)]+str(length)+text[m.end(2):]
        if isinstance(content,str):return new
        result=copy.deepcopy(content);result[0]['text']=new;return result
    return {'elapsed_ms':int(m[1]),'output_length':int(m[2]),'stable_sha256':digest(replace(0,0)), 'replace':replace}

def valid_record(record):
    return (isinstance(record,dict) and record.get('policy')==POLICY
            and all(type(record.get(k)) is int and 0<=record[k]<10**16 for k in ('elapsed_ms','output_length'))
            and isinstance(record.get('retired_stable_sha256',[]),list) and len(record.get('retired_stable_sha256',[]))<=8
            and all(isinstance(v,str) and re.fullmatch('[0-9a-f]{64}',v) for v in record.get('retired_stable_sha256',[]))
            and all(isinstance(record.get(k),str) and re.fullmatch('[0-9a-f]{64}',record[k]) for k in ('stable_sha256','result_sha256')))

def record(content):
    p=parse(content)
    if p is None:return None
    return {'policy':POLICY,'elapsed_ms':p['elapsed_ms'],'output_length':p['output_length'],
            'stable_sha256':p['stable_sha256'],'result_sha256':digest(content)}

def restore(content, baseline):
    """Return a verified first-observation representative, or None for a delta."""
    p=parse(content)
    if p is None or not valid_record(baseline) or p['stable_sha256']!=baseline['stable_sha256']:return None
    # An earlier running snapshot is still observational, not completion or credit.
    # Both counters may arrive out of order. No live output bytes are discarded:
    # this grammar contains only an output-file reference and scalar counters.
    restored=p['replace'](baseline['elapsed_ms'],baseline['output_length'])
    return restored if digest(restored)==baseline['result_sha256'] else None

def is_await(call):
    try:
        fn=call['function'];args=fn['arguments'];args=json.loads(args) if isinstance(args,str) else args
        return (fn['name']=='AwaitShell' and isinstance(args,dict) and isinstance(args.get('shell_id'),str)
                and 0<len(args['shell_id'].encode())<=4096)
    except (KeyError,TypeError,ValueError):return False

def frontier_messages(request):
    messages=request.get('messages',[])
    if not isinstance(messages,list):return []
    found=[]
    for m in reversed(messages):
        if not isinstance(m,dict):break
        if m.get('role') in ('system','developer'):continue
        if m.get('role')!='tool':break
        found.append(m)
    return list(reversed(found))

def candidate_observations(request):
    calls={}
    for m in request.get('messages',[]):
        if not isinstance(m,dict):continue
        for call in m.get('tool_calls',[]) if isinstance(m.get('tool_calls'),list) else []:
            if isinstance(call,dict) and isinstance(call.get('id'),str):calls[call['id']]=call
    out={}
    for m in frontier_messages(request):
        cid=m.get('tool_call_id');call=calls.get(cid) if isinstance(cid,str) else None
        if not call or not is_await(call):continue
        key=hashlib.sha256(cid.encode()).hexdigest();entry=record(m.get('content'))
        out[key]={'record':entry,'content':m.get('content')}
    return out

def project(request, bindings):
    if not bindings:return request
    out=copy.deepcopy(request)
    for m in frontier_messages(out):
        cid=m.get('tool_call_id')
        if not isinstance(cid,str):continue
        binding=bindings.get(hashlib.sha256(cid.encode()).hexdigest())
        if binding is None:continue
        value=restore(m.get('content'),binding)
        if value is None:raise ValueError('running_observation_projection_binding_mismatch')
        m['content']=value
    return out

def driving_results(results):
    return [r for r in results if isinstance(r,dict) and r.get('observation_kind')!='running']
