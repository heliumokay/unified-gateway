"""Independent wire-format reference rules. Standard library only; no production parser.

All parsing is local and read-only. Return hashes and bounded enums, never model
text, argument values or reasoning. The result is evidence, not authorization.
"""
import hashlib
import json
import math
import re

VERSION = 'cd1-reference-wire/1'
PROFILES = {'P-CHAT-1', 'P-BACKEND-1', 'P-JSON-1'}


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
        separators=(',', ':'), allow_nan=False).encode('utf-8')).hexdigest()


def token(value):
    return value if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_.:/+-]{1,128}', value) else None


def strict_json(text):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError('duplicate_json_key')
            out[k] = v
        return out
    def constant(_):
        raise ValueError('non_finite_json')
    value = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    pending = [value]
    while pending:
        item = pending.pop()
        if isinstance(item, str):
            item.encode('utf-8', errors='strict')
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError('non_finite_json')
        elif isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
    return value


def argument_candidates(parts):
    """Batch interpretation from contract; no shared state accumulator."""
    pieces = [s for s in parts if s]
    concatenation = ''.join(pieces)
    snapshots = bool(pieces) and all(right.startswith(left) for left, right in zip(pieces, pieces[1:]))
    representations = [('delta', concatenation)]
    if snapshots:
        representations.append(('cumulative', pieces[-1]))
    valid = []
    for mode, text in representations:
        try:
            value = strict_json(text)
            if isinstance(value, dict):
                valid.append((mode, text, value))
        except (ValueError, TypeError, UnicodeError, RecursionError):
            pass
    if not valid:
        return None, 'arguments_invalid'
    if len({digest(v[2]) for v in valid}) != 1:
        return None, 'arguments_ambiguous'
    mode, text, value = valid[0]
    return {'mode': mode, 'wire_sha256': hashlib.sha256(text.encode()).hexdigest(),
            'object_sha256': digest(value), 'bytes': len(text.encode()),
            'object': value}, None


def sse_events(raw):
    """Decode UTF-8 and assemble SSE data fields, independent of network chunks."""
    text = raw.decode('utf-8-sig', errors='strict')
    text = text.replace('\r\n', '\n').replace('\r', '\n')
    events, issues, comments = [], [], []
    data, event_name, fields = [], None, []
    def finish():
        nonlocal data, event_name, fields
        if data:
            events.append({'data': '\n'.join(data), 'event': event_name,
                           'ordinal': len(events), 'other_fields': fields})
        data, event_name, fields = [], None, []
    # A trailing single newline terminates a line, not an SSE event.
    lines = text.split('\n')
    if text.endswith('\n'):
        lines.pop()
    for line in lines:
        if line == '':
            finish()
            continue
        if line.startswith(':'):
            comments.append({'private_control': line.startswith(': gateway-control ')})
            continue
        name, sep, value = line.partition(':')
        if sep and value.startswith(' '):
            value = value[1:]
        if name == 'data':
            data.append(value)
        elif name == 'event':
            event_name = value
        else:
            fields.append(token(name))
    if data:
        issues.append({'rule_id': 'incomplete_sse_event', 'event_ordinal': len(events)})
    return events, issues, comments


def body_format_observation(raw):
    """Classify the representation of an archived body.

    Reports whether the bytes conform to the frozen SSE envelope grammar or
    parse as one strict JSON object. It never proves the original HTTP
    response headers and never feeds protocol_validation or any gate verdict.
    """
    out = {'schema': 'body-format-observation/1', 'not_response_header_proof': True,
           'body_sha256': hashlib.sha256(raw).hexdigest(),
           'sse_envelope': 'violates', 'json_object': 'violates'}
    try:
        events, issues, _ = sse_events(raw)
        if events and not issues:
            out['sse_envelope'] = 'conforms'
            out['sse_event_count'] = len(events)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        pass
    try:
        if isinstance(strict_json(raw.decode('utf-8-sig')), dict):
            out['json_object'] = 'conforms'
    except (UnicodeError, ValueError, TypeError, RecursionError):
        pass
    return out


def inspect(raw, *, profile='P-CHAT-1', catalog=None, capture_complete=None):
    if not isinstance(raw, bytes):
        raise TypeError('raw_bytes_required')
    report = {'verifier_version': VERSION, 'profile': profile,
              'body_sha256': hashlib.sha256(raw).hexdigest(), 'body_bytes': len(raw),
              'capture_complete': capture_complete, 'protocol_validation': 'unknown',
              'parameter_validation': 'not_applicable', 'schema_validation': 'not_observed',
              'issues': [], 'error_events': [], 'tools': [], 'finish_reasons': [],
              'done_count': 0, 'terminal_count': 0, 'event_count': 0,
              'client_acknowledgement': 'unknown', 'task_outcome': 'unknown'}
    issues = report['issues']
    def bad(rule, ordinal=None):
        issues.append({'rule_id': rule, 'event_ordinal': ordinal})
    if profile not in PROFILES:
        bad('profile_not_supported')
        return report
    if capture_complete is False:
        bad('capture_incomplete')
    try:
        if profile == 'P-JSON-1':
            obj = strict_json(raw.decode('utf-8-sig'))
            if not isinstance(obj, dict):
                bad('json_response_not_object')
                events = []
            elif 'error' in obj:
                events = [{'data': json.dumps(obj, ensure_ascii=False), 'ordinal': 0, 'event': None}]
            else:
                choices = obj.get('choices')
                if isinstance(choices, list):
                    for choice in choices:
                        if isinstance(choice, dict):
                            choice['delta'] = choice.pop('message', {})
                            if isinstance(choice['delta'], dict) and isinstance(choice['delta'].get('tool_calls'), list):
                                for i, call in enumerate(choice['delta']['tool_calls']):
                                    if isinstance(call, dict):
                                        call['index'] = i
                events = [{'data': json.dumps(obj, ensure_ascii=False), 'ordinal': 0, 'event': None}]
            comments = []
        else:
            events, envelope_issues, comments = sse_events(raw)
            issues.extend(envelope_issues)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        bad('invalid_utf8_or_json_envelope')
        report['protocol_validation'] = 'invalid'
        return report
    if profile != 'P-BACKEND-1' and any(c['private_control'] for c in comments):
        bad('private_control_leaked')
    report['comment_count'] = len(comments)
    report['event_count'] = len(events)
    calls, identities, content, reasoning = {}, {}, [], []
    ended, finished, errored = False, False, False
    finish = None
    business = False
    for ev in events:
        ordinal, data = ev['ordinal'], ev['data']
        if ev.get('event') not in (None, '', 'message'):
            bad('event_name_not_supported', ordinal)
        if data == '[DONE]':
            report['done_count'] += 1
            if ended:
                bad('duplicate_done', ordinal)
            if not finished and not errored and profile != 'P-BACKEND-1':
                bad('done_before_terminal', ordinal)
            ended = True
            continue
        if ended:
            bad('data_after_done', ordinal)
        try:
            obj = strict_json(data)
        except (ValueError, TypeError, RecursionError):
            bad('invalid_event_json', ordinal)
            continue
        if not isinstance(obj, dict):
            bad('event_not_object', ordinal)
            continue
        if 'error' in obj:
            if finished or errored:
                bad('conflicting_terminal_error', ordinal)
            error = obj['error']
            if not isinstance(error, dict):
                bad('invalid_error_object', ordinal)
                error = {}
            if obj.get('choices'):
                bad('error_and_business_in_same_event', ordinal)
            status = error.get('status', obj.get('status'))
            report['error_events'].append({'event_ordinal': ordinal,
                'code': token(error.get('code')), 'type': token(error.get('type')),
                'status': status if type(status) is int and 100 <= status <= 599 else None,
                'error_sha256': digest(error)})
            errored = True
            continue
        choices = obj.get('choices')
        metadata_only = choices == [] and isinstance(obj.get('usage'), dict)
        if errored:
            bad('data_after_error', ordinal)
        if finished and not metadata_only:
            bad('business_after_finish', ordinal)
        for key in ('id', 'model', 'object'):
            if key in obj:
                if not isinstance(obj[key], str) or not obj[key]:
                    bad('invalid_response_identity', ordinal)
                elif key in identities and identities[key] != obj[key]:
                    bad('response_identity_changed', ordinal)
                else:
                    identities[key] = obj[key]
        if metadata_only:
            continue
        if not isinstance(choices, list) or len(choices) != 1:
            bad('choice_count_not_supported', ordinal)
            continue
        choice = choices[0]
        if not isinstance(choice, dict) or type(choice.get('index')) is not int or choice['index'] != 0:
            bad('choice_index_not_supported', ordinal)
            continue
        business = True
        delta = choice.get('delta')
        if not isinstance(delta, dict):
            bad('delta_not_object', ordinal)
            continue
        if 'role' in delta and delta['role'] != 'assistant':
            bad('invalid_assistant_role', ordinal)
        for field, target in [('content', content), ('reasoning_content', reasoning), ('reasoning', reasoning)]:
            if field not in delta or delta[field] is None:
                continue
            if not isinstance(delta[field], str):
                bad('content_field_not_string', ordinal)
            else:
                target.append(delta[field])
                if field != 'content' and profile != 'P-BACKEND-1':
                    bad('reasoning_leaked', ordinal)
        if 'tool_calls' in delta:
            fragments = delta['tool_calls']
            if not isinstance(fragments, list):
                bad('tool_fragments_not_array', ordinal)
                fragments = []
            for fragment in fragments:
                if not isinstance(fragment, dict) or type(fragment.get('index')) is not int or fragment['index'] < 0:
                    bad('tool_index_invalid', ordinal)
                    continue
                index = fragment['index']
                call = calls.setdefault(index, {'parts': [], 'ordinals': [], 'identity': {}})
                call['ordinals'].append(ordinal)
                fn = fragment.get('function', {})
                if not isinstance(fn, dict):
                    bad('tool_function_invalid', ordinal)
                    continue
                for key, value in [('id', fragment.get('id')), ('type', fragment.get('type')), ('name', fn.get('name'))]:
                    if value is None:
                        continue
                    if not isinstance(value, str) or not value:
                        bad('tool_identity_invalid', ordinal)
                    elif key in call['identity'] and call['identity'][key] != value:
                        bad('tool_identity_changed', ordinal)
                    else:
                        call['identity'][key] = value
                if 'arguments' in fn:
                    if not isinstance(fn['arguments'], str):
                        bad('argument_fragment_not_string', ordinal)
                    else:
                        call['parts'].append(fn['arguments'])
        if choice.get('finish_reason') is not None:
            finish = choice['finish_reason']
            report['finish_reasons'].append(token(finish))
            report['terminal_count'] += 1
            if finished:
                bad('multiple_terminal_frames', ordinal)
            if finish not in ('stop', 'tool_calls', 'length', 'content_filter'):
                bad('finish_reason_not_supported', ordinal)
            finished = True
    if profile != 'P-JSON-1' and report['done_count'] != 1:
        bad('missing_done' if report['done_count'] == 0 else 'multiple_done')
    if not errored and report['terminal_count'] != 1:
        if not (profile == 'P-BACKEND-1' and report['terminal_count'] == 0 and report['done_count'] == 1):
            bad('missing_or_multiple_terminal')
    if not business and not errored:
        bad('no_response_business')
    if business:
        expected_object = 'chat.completion' if profile == 'P-JSON-1' else 'chat.completion.chunk'
        if any(k not in identities for k in ('id', 'model', 'object')) or identities.get('object') != expected_object:
            bad('response_identity_missing_or_object_invalid')
    tool_ids = set()
    for index in sorted(calls):
        call = calls[index]
        identity = call['identity']
        for k in ('id', 'name'):
            if not identity.get(k):
                bad('missing_tool_identity', call['ordinals'][0])
        if identity.get('type', 'function') != 'function':
            bad('tool_type_not_supported', call['ordinals'][0])
        if identity.get('id') in tool_ids:
            bad('duplicate_tool_id', call['ordinals'][0])
        tool_ids.add(identity.get('id'))
        resolved, failure = argument_candidates(call['parts'])
        tool = {'index': index, 'id_sha256': digest(identity.get('id')),
                'name': token(identity.get('name')), 'name_sha256': digest(identity.get('name')),
                'fragment_count': len(call['parts']),
                'fragment_hashes': [hashlib.sha256(x.encode()).hexdigest() for x in call['parts']],
                'arguments_validation': 'invalid' if failure else 'valid',
                'schema_validation': 'not_observed'}
        if failure:
            bad(failure, call['ordinals'][-1])
        else:
            tool.update({k: v for k, v in resolved.items() if k != 'object'})
            if catalog is not None:
                tool['catalog_present'] = identity.get('name') in catalog
                if not tool['catalog_present']:
                    bad('tool_not_in_request_catalog', call['ordinals'][0])
                else:
                    from gateway_evidence.schema import validate as validate_schema
                    checked = validate_schema(resolved['object'], catalog[identity['name']])
                    tool['schema_validation'] = checked['status']
                    tool['schema_check'] = checked
                    if checked['status'] == 'invalid': bad('schema_validation_failed', call['ordinals'][-1])
                    elif checked['status'] == 'unknown': bad('schema_validation_unknown', call['ordinals'][-1])
        report['tools'].append(tool)
    if finish == 'tool_calls' and not calls:
        bad('tool_finish_without_tool')
    if finish == 'stop' and calls:
        bad('stop_with_tool_calls')
    report['content_sha256'] = digest(''.join(content))
    report['content_bytes'] = len(''.join(content).encode())
    report['reasoning_bytes'] = len(''.join(reasoning).encode())
    report['response_identity_hashes'] = {k: digest(v) for k, v in identities.items()}
    if calls:
        report['parameter_validation'] = 'valid' if all(t['arguments_validation'] == 'valid' for t in report['tools']) else 'invalid'
    parameter_rules = {'arguments_invalid', 'arguments_ambiguous', 'argument_fragment_not_string'}
    schema_rules = {'catalog_schema_invalid', 'required_argument_missing', 'tool_not_in_request_catalog', 'schema_validation_failed', 'schema_validation_unknown'}
    for issue in issues:
        issue['category'] = ('parameters' if issue['rule_id'] in parameter_rules else
                             'schema' if issue['rule_id'] in schema_rules else 'protocol')
    if any(i['category'] == 'parameters' for i in issues):
        report['parameter_validation'] = 'invalid'
    if any(i['category'] == 'protocol' for i in issues):
        report['protocol_validation'] = 'invalid'
    elif errored:
        report['protocol_validation'] = 'valid_error'
    elif not finished:
        report['protocol_validation'] = 'valid_transport_only'
    elif finish in ('length', 'content_filter'):
        report['protocol_validation'] = 'valid_non_success'
    else:
        report['protocol_validation'] = 'valid_success'
    report['schema_validation'] = ('invalid' if any(i['rule_id'] in ('schema_validation_failed','tool_not_in_request_catalog') for i in issues) else 'unknown' if any(i['rule_id']=='schema_validation_unknown' for i in issues) else 'valid' if calls and all(t['schema_validation']=='valid' for t in report['tools']) else 'not_observed')
    report['validation_result'] = ('invalid' if any(i['rule_id']!='schema_validation_unknown' for i in issues)
                                   else 'unknown' if issues else report['protocol_validation'])
    return report
