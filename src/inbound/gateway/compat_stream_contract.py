"""Buffered compatibility parsing only. No Metadata, ledger or execution access.

This production implementation is independently checked by the CD-1 verifier.
It requires a complete authorized Chat envelope before Responses presentation.
"""
import codecs
import json
import math
from .tool_stream import ToolCallState


class StreamContractError(ValueError):
    def __init__(self,code):self.code=code;super().__init__(code)


def strict_object(text):
    def pairs(items):
        obj={}
        for k,v in items:
            if k in obj:raise StreamContractError('upstream_duplicate_json_key')
            obj[k]=v
        return obj
    def nonfinite(_):raise StreamContractError('upstream_nonfinite_json')
    try:obj=json.loads(text,object_pairs_hook=pairs,parse_constant=nonfinite)
    except (ValueError,UnicodeError,TypeError) as exc:
        if isinstance(exc,StreamContractError):raise
        raise StreamContractError('upstream_invalid_json') from exc
    pending=[obj]
    while pending:
        v=pending.pop()
        if isinstance(v,str):
            try:v.encode('utf-8')
            except UnicodeError as exc:raise StreamContractError('upstream_invalid_unicode') from exc
        elif isinstance(v,float) and not math.isfinite(v):raise StreamContractError('upstream_nonfinite_json')
        elif isinstance(v,dict):pending.extend(v.keys());pending.extend(v.values())
        elif isinstance(v,list):pending.extend(v)
    if not isinstance(obj,dict):raise StreamContractError('upstream_json_not_object')
    return obj


def events(raw):
    try:text=codecs.decode(raw,'utf-8-sig','strict')
    except UnicodeError as exc:raise StreamContractError('upstream_invalid_utf8') from exc
    fields=[];event=None
    # Universal line endings; blank line, not socket chunk, terminates an event.
    text=text.replace('\r\n','\n').replace('\r','\n')
    lines=text.split('\n')
    if text.endswith('\n'):lines.pop()
    for line in lines:
        if line=='':
            if fields:yield event,'\n'.join(fields)
            fields=[];event=None
        elif not line.startswith(':'):
            key,_,value=line.partition(':')
            if value.startswith(' '):value=value[1:]
            if key=='data':fields.append(value)
            elif key=='event':event=value
    if fields:raise StreamContractError('upstream_stream_incomplete')


def merge(raw):
    identity={};calls={};content=[];done=False;terminal=None;error=None;usage=None;business=False
    for name,data in events(raw):
        if done:raise StreamContractError('upstream_data_after_done')
        if name not in (None,'message'):raise StreamContractError('upstream_event_not_supported')
        if data=='[DONE]':
            if terminal is None and error is None:raise StreamContractError('upstream_stream_incomplete')
            done=True;continue
        obj=strict_object(data)
        if 'error' in obj:
            if error is not None or terminal is not None or not isinstance(obj['error'],dict) or obj.get('choices'):
                raise StreamContractError('upstream_conflicting_error')
            error=obj['error'];continue
        if error is not None:raise StreamContractError('upstream_data_after_error')
        choices=obj.get('choices')
        metadata=choices==[] and isinstance(obj.get('usage'),dict)
        if terminal is not None and not metadata:raise StreamContractError('upstream_data_after_finish')
        for key in ('id','model','object'):
            if key in obj:
                value=obj[key]
                if not isinstance(value,str) or not value or (key in identity and identity[key]!=value):
                    raise StreamContractError('upstream_response_identity_conflict')
                identity[key]=value
        if isinstance(obj.get('usage'),dict):usage=obj['usage']
        if metadata:continue
        if not isinstance(choices,list) or len(choices)!=1 or not isinstance(choices[0],dict):raise StreamContractError('upstream_choices_not_supported')
        choice=choices[0]
        if type(choice.get('index')) is not int or choice['index']!=0:raise StreamContractError('upstream_choice_index_invalid')
        delta=choice.get('delta')
        if not isinstance(delta,dict):raise StreamContractError('upstream_delta_invalid')
        business=True
        if delta.get('role','assistant')!='assistant':raise StreamContractError('upstream_role_invalid')
        if delta.get('content') is not None:
            if not isinstance(delta['content'],str):raise StreamContractError('upstream_content_invalid')
            content.append(delta['content'])
        fragments=delta.get('tool_calls',[])
        if not isinstance(fragments,list):raise StreamContractError('upstream_tool_array_invalid')
        for fragment in fragments:
            if not isinstance(fragment,dict) or type(fragment.get('index')) is not int or fragment['index']<0:raise StreamContractError('upstream_tool_index_invalid')
            index=fragment['index'];state=calls.setdefault(index,{'id':None,'type':None,'name':None,'function':ToolCallState(index=index),'custom_input':[]})
            kind=fragment.get('type',state['type'] or 'function')
            if kind not in ('function','custom'):raise StreamContractError('upstream_tool_type_not_supported')
            payload=fragment.get('custom' if kind=='custom' else 'function',{})
            if not isinstance(payload,dict):raise StreamContractError('upstream_tool_payload_invalid')
            for key,value in [('id',fragment.get('id')),('type',kind),('name',payload.get('name'))]:
                if value is None:continue
                if not isinstance(value,str) or not value or (state[key] is not None and state[key]!=value):raise StreamContractError('upstream_tool_identity_conflict')
                state[key]=value
            field='input' if kind=='custom' else 'arguments'
            if field in payload:
                if not isinstance(payload[field],str):raise StreamContractError('upstream_tool_arguments_invalid')
                if kind=='custom':state['custom_input'].append(payload[field])
                else:state['function'].add_arguments(payload[field])
        if choice.get('finish_reason') is not None:
            terminal=choice['finish_reason']
            if terminal not in ('stop','tool_calls','length','content_filter'):raise StreamContractError('upstream_finish_not_supported')
    if not done:raise StreamContractError('upstream_stream_incomplete')
    if error is not None:return {'error':error}
    if not business or set(identity)!={'id','model','object'} or identity['object']!='chat.completion.chunk':raise StreamContractError('upstream_response_identity_missing')
    if terminal not in ('stop','tool_calls'):raise StreamContractError('upstream_non_success_finish')
    output=[];ids=set()
    for index,state in sorted(calls.items()):
        if not state['id'] or not state['name'] or state['id'] in ids:raise StreamContractError('upstream_tool_identity_invalid')
        ids.add(state['id'])
        if state['type']=='custom':output.append({'id':state['id'],'type':'custom','custom':{'name':state['name'],'input':''.join(state['custom_input'])}})
        else:
            args=state['function'].resolve_arguments()
            if state['function'].resolution_error:raise StreamContractError('upstream_tool_arguments_invalid')
            strict_object(args)
            output.append({'id':state['id'],'type':'function','function':{'name':state['name'],'arguments':args}})
    if (terminal=='tool_calls')!=bool(output):raise StreamContractError('upstream_finish_tool_mismatch')
    message={'role':'assistant','content':''.join(content)}
    if output:message['tool_calls']=output
    result={'id':identity['id'],'model':identity['model'],'object':'chat.completion','choices':[{'index':0,'message':message,'finish_reason':terminal}]}
    if usage is not None:result['usage']=usage
    return result


def normalize_nonstream(chat):
    if not isinstance(chat,dict):raise StreamContractError('upstream_json_not_object')
    if 'error' in chat:
        if not isinstance(chat['error'],dict) or chat.get('choices'):raise StreamContractError('upstream_conflicting_error')
        return {'error':chat['error']}
    choices=chat.get('choices')
    if chat.get('object')!='chat.completion' or not isinstance(choices,list) or len(choices)!=1 or not isinstance(choices[0],dict):raise StreamContractError('upstream_choices_not_supported')
    choice=choices[0];message=choice.get('message')
    if not isinstance(message,dict):raise StreamContractError('upstream_delta_invalid')
    delta=dict(message)
    if 'tool_calls' in delta:
        if not isinstance(delta['tool_calls'],list) or any(not isinstance(t,dict) for t in delta['tool_calls']):raise StreamContractError('upstream_tool_array_invalid')
        delta['tool_calls']=[{**t,'index':i} for i,t in enumerate(delta['tool_calls'])]
    obj={**chat,'object':'chat.completion.chunk','choices':[{'index':choice.get('index'),'delta':delta,'finish_reason':choice.get('finish_reason')}]}
    try:raw=b'data: '+json.dumps(obj,ensure_ascii=False,allow_nan=False).encode()+b'\n\ndata: [DONE]\n\n'
    except (ValueError,UnicodeError) as exc:raise StreamContractError('upstream_invalid_json') from exc
    return merge(raw)
