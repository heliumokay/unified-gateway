"""Bounded best-effort facts, never an execution authority or a durable queue.

Publish uses try-lock and fixed primitive fields; no JSON, hashing, disk,
network, callbacks or awaiting on the producer path. Query alone serializes.
"""
import collections
import hashlib
import json
import re
import threading
import time
import uuid

SCHEMA='component-lifecycle-fact/1'
PROTOCOL='component-lifecycle-export/1'
KINDS={'primary':frozenset(('ADMISSION_OBSERVED','TOOL_OBSERVATION','EFFECT_PROGRESS_OBSERVED')),
       'inbound':frozenset(('INTAKE_POLICY_OBSERVED','CONTEXT_TRANSFORM_OBSERVED'))}
IDS=('edge_transaction_id','request_id','transaction_id','agent_run_id','run_step_id','attachment_id')
DETAILS=frozenset(('decision','reason_code','observation_class','effect_class','rule_version',
                  'authorized_fingerprint_sha256','transcript_fingerprint_sha256','result_sha256','tool_call_id_sha256',
                  'input_sha256','output_sha256','request_hash','effect_projection_sha256',
                  'observed_tool_count','latency_ms','route','context_mode','http_status'))
TOKEN=re.compile(r'[A-Za-z0-9._:/+-]{1,128}')


def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()


class Observations:
    def __init__(self,component,capacity=1024):
        if component not in KINDS or type(capacity) is not int or not 1<=capacity<=4096:raise ValueError('source_configuration')
        self.component=component;self.epoch=uuid.uuid4().hex
        self.source_id=hashlib.sha256(('component-lifecycle/1:'+component+':'+self.epoch).encode()).hexdigest()
        self.capacity=capacity;self._rows=collections.deque(maxlen=capacity);self._seq=0
        self._lock=threading.Lock();self._capture_incomplete=False;self._dropped_lower_bound=0

    def publish(self,kind,identities,details):
        # No observer failure escapes to the existing producer decision.
        try:
            if type(kind) is not str or kind not in KINDS[self.component] or type(identities) is not dict or type(details) is not dict:
                self._capture_incomplete=True;return
            if len(identities)>len(IDS) or len(details)>len(DETAILS):self._capture_incomplete=True;return
            fields=[]
            for key,value in identities.items():
                if key not in IDS or (value is not None and (type(value) is not str or not TOKEN.fullmatch(value))):self._capture_incomplete=True;return
                fields.append((key,value))
            for key,value in details.items():
                if key not in DETAILS or not (value is None or type(value) is bool or (type(value) is int and 0<=value<2**63) or (type(value) is str and TOKEN.fullmatch(value))):self._capture_incomplete=True;return
                if (key.endswith('_sha256') or key=='request_hash') and value is not None and (type(value) is not str or not re.fullmatch('[0-9a-f]{64}',value)):
                    self._capture_incomplete=True;return
                fields.append((key,value))
            stamp=time.time_ns()//1000000
            if not self._lock.acquire(False):
                self._capture_incomplete=True;self._dropped_lower_bound+=1;return
            try:
                self._seq+=1;self._rows.append((self._seq,stamp,kind,tuple(fields)))
            finally:self._lock.release()
        except Exception:
            self._capture_incomplete=True

    def read(self,*,epoch=None,after=0,limit=64):
        if type(after) is not int or after<0 or type(limit) is not int or not 1<=limit<=64 or (epoch is not None and (type(epoch) is not str or not re.fullmatch('[0-9a-f]{32}',epoch))):raise ValueError('invalid_query')
        if not self._lock.acquire(False):return {'protocol':PROTOCOL,'error':'reader_busy'}
        try:
            high=self._seq;low=self._rows[0][0] if self._rows else high+1
            selected=tuple(v for v in self._rows if v[0]>after)[:limit]
        finally:self._lock.release()
        descriptor={'source_component':self.component,'source_id':self.source_id,'source_epoch':self.epoch,
                    'high_seq':high,'lowest_retained_seq':low,'capacity':self.capacity,
                    'capture_incomplete':self._capture_incomplete,'dropped_lower_bound':self._dropped_lower_bound,
                    'counter_semantics':'lower_bound','source_authority':'sideband_observation'}
        if epoch is not None and epoch!=self.epoch:return {'protocol':PROTOCOL,'error':'epoch_changed','source':descriptor}
        if after>high:return {'protocol':PROTOCOL,'error':'cursor_ahead','source':descriptor}
        if after<low-1:return {'protocol':PROTOCOL,'error':'window_expired','source':descriptor}
        rows=[]
        for seq,stamp,kind,fields in selected:
            row={'schema_version':SCHEMA,'source_component':self.component,'source_id':self.source_id,'source_epoch':self.epoch,
                 'sequence':seq,'occurred_at_ms':stamp,'fact_type':kind,'source_authority':'sideband_observation',**dict(fields)}
            row['source_sha256']=hashlib.sha256(canonical(row)).hexdigest();rows.append(row)
        return {'protocol':PROTOCOL,'source':descriptor,'after_seq':after,'through_seq':high,
                'next_seq':rows[-1]['sequence'] if rows else after,'rows':rows}
