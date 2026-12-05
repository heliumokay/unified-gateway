"""Fixed read-only local endpoint. Credentials are never accepted through query."""
import hmac
import ipaddress
import os
import re
from urllib.parse import parse_qs,urlsplit
from .lifecycle_observation import canonical,PROTOCOL

PATH='/admin/component-lifecycle'


def response(method,target,peer,headers,observer,*,environ=None):
    denied=(404,b'{"error":"not_found"}')
    env=os.environ if environ is None else environ
    try:
        if method!='GET' or not ipaddress.ip_address(peer).is_loopback:return denied
        items=list(headers.items())
        if any(k.lower() in ('forwarded','x-real-ip') or k.lower().startswith('x-forwarded-') for k,v in items):return denied
        auth=[v for k,v in items if k.lower()=='authorization']
        path=env.get('GATEWAY_COMPONENT_EXPORT_TOKEN_FILE') or env.get('GATEWAY_LEDGER_EXPORT_TOKEN_FILE')
        if not path or len(auth)!=1:return denied
        with open(path,'rb') as stream:key=stream.read(130).strip().decode('ascii')
        if not re.fullmatch('[0-9a-f]{64}',key) or type(auth[0]) is not str or not hmac.compare_digest(auth[0],'Bearer '+key):return denied
    except Exception:return denied
    try:
        if type(target) is not str or len(target)>1024:raise ValueError('invalid_query')
        parsed=urlsplit(target)
        if parsed.path!=PATH:return denied
        if parsed.scheme or parsed.netloc or parsed.fragment:raise ValueError('invalid_query')
        values=parse_qs(parsed.query,strict_parsing=True,keep_blank_values=True,max_num_fields=3)
        if set(values)-{'epoch','after','limit'} or any(len(v)!=1 for v in values.values()):raise ValueError('invalid_query')
        query={'epoch':None,'after':0,'limit':64}
        for k,v in values.items():
            text=v[0]
            if k=='epoch':query[k]=text
            else:
                if not re.fullmatch('[0-9]{1,19}',text):raise ValueError('invalid_query')
                query[k]=int(text)
        if observer is None:raise RuntimeError('source_unavailable')
        out=observer.read(**query);raw=canonical(out)
        if len(raw)>512*1024:raise RuntimeError('read_budget')
        return {'epoch_changed':409,'cursor_ahead':409,'window_expired':409,'reader_busy':503}.get(out.get('error'),200),raw
    except ValueError:return 400,canonical({'protocol':PROTOCOL,'error':'invalid_query'})
    except Exception:return 503,canonical({'protocol':PROTOCOL,'error':'source_unavailable'})
