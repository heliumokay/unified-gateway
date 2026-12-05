"""Independent verifier for the frozen legacy Responses adapter subset only."""
import hashlib
from .wire import strict_json, sse_events, digest, token, argument_candidates

VERSION = 'cd1-reference-responses/1'
PROFILE = 'P-RESPONSES-ADAPTER-1'
EVENTS = {'response.created', 'response.output_item.added', 'response.content_part.added',
          'response.output_text.delta', 'response.output_text.done',
          'response.function_call_arguments.done', 'response.custom_tool_call_input.done',
          'response.output_item.done', 'response.completed'}


def inspect(raw, *, streaming=True, capture_complete=None, catalog=None):
    # The existing Gateway error envelope is shared across both endpoints.
    # Dispatch only on its explicit first object, then verify the ENTIRE body.
    # A Responses failed object is a different, unsupported event profile.
    try:
        first = strict_json(sse_events(raw)[0][0]['data']) if streaming else strict_json(raw.decode('utf-8-sig'))
    except (ValueError, TypeError, UnicodeError, RecursionError, IndexError):
        first = None
    if isinstance(first, dict) and set(first)=={'error'} and isinstance(first['error'], dict):
        from .wire import inspect as inspect_envelope
        checked = inspect_envelope(raw,profile='P-CHAT-1' if streaming else 'P-JSON-1',capture_complete=capture_complete,catalog=catalog)
        checked.update(profile=PROFILE,envelope='gateway_error',success_profile=False)
        return checked
    r = {'verifier_version': VERSION, 'profile': PROFILE,
         'body_sha256': hashlib.sha256(raw).hexdigest(), 'body_bytes': len(raw),
         'capture_complete': capture_complete, 'protocol_validation': 'unknown',
         'parameter_validation': 'not_applicable', 'schema_validation': 'not_observed',
         'issues': [], 'error_events': [], 'tools': [], 'event_count': 0,
         'terminal_count': 0, 'client_acknowledgement': 'unknown', 'task_outcome': 'unknown'}
    def bad(rule, ordinal=None, category='protocol'):
        r['issues'].append({'rule_id': rule, 'event_ordinal': ordinal, 'category': category})
    if capture_complete is False: bad('capture_incomplete')
    created, final, items = None, None, {}
    if streaming:
        try:
            events, faults, comments = sse_events(raw)
        except (UnicodeError, ValueError):
            bad('invalid_utf8'); events, faults, comments = [], [], []
        for fault in faults: bad(fault['rule_id'], fault['event_ordinal'])
        if any(c['private_control'] for c in comments): bad('private_control_leaked')
        r['event_count'] = len(events)
        for e in events:
            ordinal = e['ordinal']
            if final is not None: bad('data_after_response_completed', ordinal)
            try: obj = strict_json(e['data'])
            except (ValueError, TypeError, UnicodeError, RecursionError):
                bad('event_json_invalid', ordinal); continue
            if not isinstance(obj, dict): bad('event_not_object', ordinal); continue
            kind = obj.get('type')
            if not isinstance(kind, str) or kind not in EVENTS:
                bad('response_event_not_supported', ordinal, 'unsupported'); continue
            if e['event'] != kind: bad('event_type_mismatch', ordinal)
            if kind == 'response.created':
                value = obj.get('response')
                if ordinal != 0 or created is not None: bad('response_created_not_first_or_duplicate', ordinal)
                if not isinstance(value, dict): bad('response_created_invalid', ordinal); continue
                created = value
                if value.get('status') != 'in_progress' or value.get('output') != []:
                    bad('response_created_state_invalid', ordinal)
                continue
            if created is None: bad('event_before_response_created', ordinal)
            if kind == 'response.completed':
                r['terminal_count'] += 1
                value = obj.get('response')
                if not isinstance(value, dict): bad('response_completed_invalid', ordinal); continue
                final = value
                if any(v['done'] is None for v in items.values()): bad('response_completed_before_items', ordinal)
                expected = [items[k]['done'] for k in sorted(items)]
                if digest(value.get('output')) != digest(expected): bad('response_final_output_mismatch', ordinal)
                if isinstance(created, dict):
                    for field in ('id', 'model', 'object'):
                        if value.get(field) != created.get(field): bad('response_identity_changed', ordinal)
                continue
            index = obj.get('output_index')
            if type(index) is not int or index < 0:
                bad('output_index_invalid', ordinal); continue
            if kind == 'response.output_item.added':
                item = obj.get('item')
                if not isinstance(item, dict): bad('added_item_invalid', ordinal); continue
                if index in items: bad('duplicate_output_index', ordinal); continue
                if index != len(items): bad('output_index_not_contiguous', ordinal)
                if not isinstance(item.get('id'), str) or not item.get('id'): bad('item_id_missing', ordinal)
                if item.get('id') in [v['added'].get('id') for v in items.values()]: bad('duplicate_item_id', ordinal)
                if item.get('status') != 'in_progress': bad('added_item_state_invalid', ordinal)
                items[index] = {'added': item, 'done': None, 'part': False, 'text': [], 'value_done': False, 'value': None}
                continue
            current = items.get(index)
            if current is None: bad('item_event_before_added', ordinal); continue
            if current['done'] is not None: bad('event_after_item_done', ordinal)
            added = current['added']; item_type = added.get('type')
            if kind == 'response.output_item.done':
                item = obj.get('item')
                if not isinstance(item, dict): bad('done_item_invalid', ordinal); continue
                if not current['value_done']: bad('item_done_before_value_done', ordinal)
                if digest({**added, 'status':'completed'}) != digest(item): bad('item_identity_or_payload_changed', ordinal)
                if item.get('status') != 'completed': bad('done_item_state_invalid', ordinal)
                current['done'] = item
                if item_type == 'message':
                    content = item.get('content')
                    if not isinstance(content, list) or len(content) != 1 or not isinstance(content[0], dict) or content[0].get('text') != current['value']:
                        bad('item_text_mismatch', ordinal)
                elif item_type in ('function_call', 'custom_tool_call'):
                    field = 'arguments' if item_type == 'function_call' else 'input'
                    if item.get(field) != current['value']: bad('item_argument_or_input_mismatch', ordinal)
                continue
            if obj.get('item_id') != added.get('id'): bad('item_reference_mismatch', ordinal)
            if kind in ('response.content_part.added', 'response.output_text.delta', 'response.output_text.done'):
                if item_type != 'message': bad('text_event_on_nonmessage', ordinal)
                if type(obj.get('content_index')) is not int or obj['content_index'] != 0: bad('content_index_invalid', ordinal)
                if kind == 'response.content_part.added':
                    if current['part']: bad('duplicate_content_part', ordinal)
                    part = obj.get('part')
                    if not isinstance(part, dict) or part.get('type') != 'output_text' or part.get('text') != '': bad('content_part_invalid', ordinal)
                    current['part'] = True
                else:
                    if not current['part']: bad('text_before_content_part', ordinal)
                    if current['value_done']: bad('text_after_text_done', ordinal)
                    if kind == 'response.output_text.delta':
                        if not isinstance(obj.get('delta'), str): bad('text_delta_invalid', ordinal)
                        else: current['text'].append(obj['delta'])
                    else:
                        if not isinstance(obj.get('text'), str) or obj['text'] != ''.join(current['text']): bad('text_done_mismatch', ordinal)
                        current['value_done'] = True; current['value'] = obj.get('text')
            elif kind in ('response.function_call_arguments.done', 'response.custom_tool_call_input.done'):
                expected_type, field = ('function_call','arguments') if kind == 'response.function_call_arguments.done' else ('custom_tool_call','input')
                if item_type != expected_type: bad('value_event_type_mismatch', ordinal)
                if current['value_done']: bad('duplicate_value_done', ordinal)
                if not isinstance(obj.get(field), str): bad('value_not_string', ordinal)
                current['value_done'] = True; current['value'] = obj.get(field)
        if created is None: bad('response_created_missing')
        if r['terminal_count'] != 1: bad('response_completed_missing_or_multiple')
    else:
        try: final = strict_json(raw.decode('utf-8-sig'))
        except (ValueError, TypeError, UnicodeError, RecursionError): bad('response_json_invalid')
        if isinstance(final, dict): r['terminal_count'] = 1
        else: bad('response_not_object')
    if final is not None:
        if not isinstance(final, dict): bad('response_not_object')
        else:
            if final.get('status') != 'completed' or final.get('error') is not None or final.get('incomplete_details') is not None:
                bad('response_non_success_profile_not_supported', category='unsupported')
                error = final.get('error')
                if isinstance(error, dict):
                    status = error.get('status')
                    r['error_events'].append({'code': token(error.get('code')), 'type': token(error.get('type')),
                        'status': status if type(status) is int and 100<=status<=599 else None, 'error_sha256':digest(error)})
            if final.get('object') != 'response' or any(not isinstance(final.get(k),str) or not final[k] for k in ('id','model')):
                bad('response_identity_invalid')
            output = final.get('output')
            if not isinstance(output, list): bad('response_output_invalid'); output=[]
            seen_items, seen_calls, text = set(), set(), []
            for index,item in enumerate(output):
                if not isinstance(item, dict): bad('output_item_not_object'); continue
                item_id = item.get('id')
                if not isinstance(item_id,str) or not item_id: bad('item_id_missing')
                elif item_id in seen_items: bad('duplicate_item_id')
                else: seen_items.add(item_id)
                if item.get('status') != 'completed': bad('done_item_state_invalid')
                kind = item.get('type')
                if kind == 'message':
                    content = item.get('content')
                    if item.get('role') != 'assistant' or not isinstance(content,list) or len(content)!=1 or not isinstance(content[0],dict) or content[0].get('type')!='output_text' or not isinstance(content[0].get('text'),str):
                        bad('message_content_profile_invalid')
                    else: text.append(content[0]['text'])
                elif kind in ('function_call','custom_tool_call'):
                    cid,name = item.get('call_id'),item.get('name')
                    if not isinstance(cid,str) or not cid: bad('call_id_missing')
                    elif cid in seen_calls: bad('duplicate_call_id')
                    else: seen_calls.add(cid)
                    if not isinstance(name,str) or not name: bad('tool_name_missing')
                    tool={'index':index,'id_sha256':digest(cid),'name':token(name),'name_sha256':digest(name),'kind':kind,'schema_validation':'not_observed'}
                    if kind == 'function_call':
                        value=item.get('arguments'); resolved,failure=argument_candidates([value]) if isinstance(value,str) else (None,'arguments_invalid')
                        tool['arguments_validation']='invalid' if failure else 'valid'
                        if failure: bad(failure,category='parameters')
                        else:
                            tool.update({k:v for k,v in resolved.items() if k!='object'})
                            if catalog is not None:
                                if name not in catalog: bad('tool_not_in_request_catalog',category='schema')
                                else:
                                    from gateway_evidence.schema import validate as validate_schema
                                    checked=validate_schema(resolved['object'],catalog[name])
                                    tool['schema_validation']=checked['status'];tool['schema_check']=checked
                                    if checked['status']=='invalid':bad('schema_validation_failed',category='schema')
                                    elif checked['status']=='unknown':bad('schema_validation_unknown',category='schema')
                    else:
                        value=item.get('input');tool['arguments_validation']='not_applicable'
                        if not isinstance(value,str): bad('custom_input_invalid')
                        else:tool['input_sha256']=digest(value)
                    r['tools'].append(tool)
                else:bad('output_item_type_not_supported',category='unsupported')
            r['content_sha256']=digest(''.join(text));r['content_bytes']=len(''.join(text).encode())
            r['response_identity_hashes']={k:digest(final.get(k)) for k in ('id','model','object')}
    r['parameter_validation']='invalid' if any(i['category']=='parameters' for i in r['issues']) else ('valid' if any(t['kind']=='function_call' for t in r['tools']) else 'not_applicable')
    if any(i['category']=='protocol' for i in r['issues']):r['protocol_validation']='invalid'
    elif any(i['category']=='unsupported' for i in r['issues']):r['protocol_validation']='unknown'
    else:r['protocol_validation']='valid_success'
    functions=[t for t in r['tools'] if t['kind']=='function_call']
    r['schema_validation']=('invalid' if any(i['rule_id'] in ('schema_validation_failed','tool_not_in_request_catalog') for i in r['issues'])
        else 'unknown' if any(i['rule_id']=='schema_validation_unknown' for i in r['issues'])
        else 'valid' if functions and all(t['schema_validation']=='valid' for t in functions) else 'not_observed')
    r['validation_result']=('invalid' if any(i['category']!='unsupported' and i['rule_id']!='schema_validation_unknown' for i in r['issues'])
        else 'unknown' if r['schema_validation']=='unknown' else r['protocol_validation'])
    return r
