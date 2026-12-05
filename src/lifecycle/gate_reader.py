"""One bounded loopback read per poll; failures never send control operations."""
import http.client
import json
import re
from urllib.parse import urlencode
from gate_contract import MAX_BODY, checked_page


def query_for(state):
    return dict(source_epoch=state.get('gate_epoch'), after_seq=state.get('cursor', 0),
                through_seq=state.get('gate_through'), anchor=state.get('anchor'), limit=64)


def parse(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out: raise ValueError('duplicate_key')
            out[key] = value
        return out
    def bad(_): raise ValueError('nonfinite_json')
    if len(raw) > MAX_BODY: raise ValueError('gate_body_budget')
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def read_gate(config, after, anchor):
    query = config['_gate_query']
    if query['after_seq'] != after or query['anchor'] != anchor:
        raise ValueError('gate_request_position')
    with open(config['token_file'], 'rb') as source:
        token = source.read(130).strip().decode('ascii')
    if re.fullmatch('[a-f0-9]{64}', token) is None: raise ValueError('token_shape')
    target = '/admin/gate-observations?' + urlencode({k:v for k,v in query.items() if v is not None})
    port = config.get('port',8081)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError('gate_port')
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=1)
    try:
        connection.request('GET', target, headers={'Authorization':'Bearer '+token, 'Connection':'close'})
        response = connection.getresponse()
        if response.status not in (200,400,409,503): raise ValueError('gate_export_unavailable')
        page = parse(response.read(MAX_BODY+1))
        if checked_page(page, query) != response.status: raise ValueError('gate_status_mismatch')
        return page
    finally:
        connection.close()
