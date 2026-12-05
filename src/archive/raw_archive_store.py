"""Independent authenticated, encrypted, append-only raw archive storage."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import struct
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b'GRAFILE1'
FRAME = struct.Struct('!QI12s')
STAGES = {'inbound': {'cursor_request', 'cursor_response', 'normalized_request', 'normalized_response'},
          'primary': {'primary_received', 'primary_request', 'authorized_output', 'primary_backend_request', 'primary_backend_response'}}
IDS = {'edge_transaction_id', 'request_id', 'transaction_id', 'run_step_id', 'capture_group_id'}
TOKEN = re.compile(r'[A-Za-z0-9._:/-]{1,256}')
FIELDS = IDS | {'request_id_origin', 'path', 'content_type', 'status', 'capture_outcome'}
TERMINATIONS = {'returned', 'app_returned', 'app_or_transport_exception'}
SCHEMA = '''CREATE TABLE IF NOT EXISTS artifacts (
 artifact_id TEXT PRIMARY KEY, role TEXT NOT NULL, stage TEXT NOT NULL,
 edge_transaction_id TEXT, request_id TEXT, transaction_id TEXT, run_step_id TEXT,
 metadata TEXT NOT NULL, state TEXT NOT NULL, created_at_ms INTEGER NOT NULL,
 closed_at_ms INTEGER, bytes INTEGER NOT NULL DEFAULT 0, sha256 TEXT,
 footer TEXT, file_sha256 TEXT, producer_instance TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS edge_lookup ON artifacts(edge_transaction_id,created_at_ms);
 CREATE INDEX IF NOT EXISTS request_lookup ON artifacts(request_id,created_at_ms);
 CREATE INDEX IF NOT EXISTS step_lookup ON artifacts(run_step_id,created_at_ms);
 CREATE INDEX IF NOT EXISTS transaction_lookup ON artifacts(transaction_id,created_at_ms);
 CREATE TABLE IF NOT EXISTS producers (
 role TEXT NOT NULL, instance TEXT NOT NULL, observed_at_ms INTEGER NOT NULL,
 status TEXT NOT NULL, PRIMARY KEY(role,instance));'''

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode()

def validate_begin(value, role):
    if type(value) is not dict or value.get('stage') not in STAGES.get(role, set()):
        raise ValueError('producer_stage_boundary')
    instance = value.get('producer_instance')
    if not isinstance(instance, str) or not re.fullmatch('[0-9a-f]{32}', instance):
        raise ValueError('producer_instance')
    meta = value.get('metadata')
    if type(meta) is not dict or not set(meta) <= FIELDS:
        raise ValueError('metadata_fields')
    for k,v in meta.items():
        if k in IDS and (not isinstance(v, str) or not TOKEN.fullmatch(v)):
            raise ValueError('correlation_shape')
        if k == 'request_id_origin' and v not in ('gateway_generated', 'client_supplied', 'unknown'):
            raise ValueError('origin_shape')
        if k == 'path' and v not in ('/v1/chat/completions', '/v1/responses'):
            raise ValueError('path_shape')
        if k == 'capture_outcome' and (value['stage'] != 'primary_backend_response' or v not in ('response_eof', 'read_interrupted', 'buffer_limit', 'headers_unavailable')):
            raise ValueError('backend_capture_outcome')
        if k == 'status' and (type(v) is not int or not 100 <= v <= 599):
            raise ValueError('status_shape')
        if k == 'content_type' and v not in ('text/event-stream', 'application/json'):
            raise ValueError('content_type_shape')
    return meta

def validate_footer(v):
    if type(v) is not dict or set(v) != {'chunks','bytes','loss','observed_complete','termination','status'}:
        raise ValueError('footer_shape')
    if any(type(v[k]) is not int or not 0 <= v[k] <= 2**40 for k in ('chunks','bytes')):
        raise ValueError('footer_counters')
    if any(type(v[k]) is not bool for k in ('loss','observed_complete')):
        raise ValueError('footer_flags')
    if v['termination'] not in TERMINATIONS:
        raise ValueError('footer_termination')
    if v['status'] is not None and (type(v['status']) is not int or not 100 <= v['status'] <= 599):
        raise ValueError('footer_status')

class Store:
    def __init__(self, root, key, *, reserve_bytes=5*1024**3, max_active=256, max_artifact_bytes=256*1024**2):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.objects = self.root / 'objects'
        self.objects.mkdir(mode=0o700, exist_ok=True)
        self.cipher = AESGCM(key)
        self.reserve, self.max_active, self.max_artifact = reserve_bytes, max_active, max_artifact_bytes
        self.c = sqlite3.connect(self.root/'index.db', timeout=1)
        self.c.execute('PRAGMA journal_mode=WAL')
        self.c.execute('PRAGMA synchronous=FULL')
        self.c.executescript(SCHEMA)
        # Unfinished files are retained, never promoted to complete after restart.
        self.c.execute("UPDATE artifacts SET state='interrupted' WHERE state='recording'")
        self.c.commit()
        self.active = {}
        self.stats = {'started':0, 'complete':0, 'incomplete':0, 'rejected':0, 'write_errors':0}

    def _path(self, aid):
        if not re.fullmatch('[0-9a-f]{32}', aid):
            raise ValueError('artifact_identity')
        return self.objects/(aid+'.gra')

    def _write(self, item, kind, seq, body):
        nonce = os.urandom(12)
        aad = item['aid'].encode()+kind+struct.pack('!Q',seq)
        ciphertext = self.cipher.encrypt(nonce, body, aad)
        frame = kind + FRAME.pack(seq,len(ciphertext),nonce) + ciphertext
        view=memoryview(frame)
        while view:
            written=item['file'].write(view)
            if not written: raise OSError('short_archive_write')
            view=view[written:]
        item['file_hash'].update(frame)

    def _start(self, role, aid, value):
        meta = validate_begin(value, role)
        if aid in self.active or self.c.execute('SELECT 1 FROM artifacts WHERE artifact_id=?',(aid,)).fetchone():
            raise ValueError('artifact_identity_reused')
        if len(self.active) >= self.max_active or shutil.disk_usage(self.root).free < self.reserve:
            raise ValueError('archive_capacity')
        path = self._path(aid)
        f = open(path, 'xb', buffering=0)
        os.chmod(path, 0o600)
        item = {'aid':aid, 'role':role, 'file':f, 'hash':hashlib.sha256(),
                'file_hash':hashlib.sha256(MAGIC), 'seq':0, 'bytes':0,
                'loss':False, 'touched':time.monotonic()}
        self.active[aid] = item
        magic_view=memoryview(MAGIC)
        while magic_view:
            written=f.write(magic_view)
            if not written: raise OSError('short_archive_header')
            magic_view=magic_view[written:]
        self._write(item,b'H',0,canonical({'role':role,**value}))
        self.c.execute('''INSERT INTO artifacts
          (artifact_id,role,stage,edge_transaction_id,request_id,transaction_id,run_step_id,
           metadata,state,created_at_ms,producer_instance) VALUES (?,?,?,?,?,?,?,?,?,?,?)''',
          (aid,role,value['stage'],meta.get('edge_transaction_id'),meta.get('request_id'),
           meta.get('transaction_id'),meta.get('run_step_id'),canonical(meta).decode(),
           'recording',int(time.time()*1000),value['producer_instance']))
        self.c.commit()
        self.stats['started'] += 1

    def _finish(self, item, footer):
        validate_footer(footer)
        complete = (footer['observed_complete'] and not footer['loss'] and not item['loss'] and
                    footer['chunks']==item['seq'] and footer['bytes']==item['bytes'])
        state = 'complete' if complete else 'incomplete'
        final = {**footer, 'archive_state':state, 'stored_bytes':item['bytes'],
                 'stored_sha256':item['hash'].hexdigest()}
        self._write(item,b'F',item['seq'],canonical(final))
        item['file'].flush()
        os.fsync(item['file'].fileno())
        item['file'].close()
        self.c.execute('''UPDATE artifacts SET state=?,closed_at_ms=?,bytes=?,sha256=?,footer=?,file_sha256=?
                          WHERE artifact_id=?''',
                       (state,int(time.time()*1000),item['bytes'],item['hash'].hexdigest(),
                        canonical(final).decode(),item['file_hash'].hexdigest(),item['aid']))
        self.c.commit()
        del self.active[item['aid']]
        self.stats[state] += 1

    def ingest(self, role, kind, aid, seq, body):
        try:
            if kind == 4:
                v=json.loads(body)
                if type(v) is not dict or set(v) != {'instance','pid','dropped','send_errors','queue_bytes','queue_items'}:
                    raise ValueError('heartbeat_shape')
                if not isinstance(v['instance'],str) or not re.fullmatch('[0-9a-f]{32}',v['instance']):
                    raise ValueError('heartbeat_instance')
                if any(type(v[k]) is not int or v[k]<0 for k in v if k!='instance'):
                    raise ValueError('heartbeat_counter')
                self.c.execute('INSERT OR REPLACE INTO producers VALUES (?,?,?,?)',
                               (role,v['instance'],int(time.time()*1000),canonical(v).decode()))
                self.c.commit()
                return
            if kind == 1:
                if seq != 0: raise ValueError('begin_sequence')
                self._start(role,aid,json.loads(body))
                return
            item = self.active.get(aid)
            if item is None or item['role'] != role:
                raise ValueError('artifact_owner_or_begin_missing')
            item['touched'] = time.monotonic()
            if kind == 2:
                if not body or len(body)>32768: raise ValueError('chunk_size')
                if seq != item['seq']: item['loss'] = True
                if seq < item['seq']: return
                if item['bytes']+len(body)>self.max_artifact or shutil.disk_usage(self.root).free<self.reserve:
                    raise ValueError('archive_capacity')
                self._write(item,b'D',seq,body)
                item['hash'].update(body)
                item['bytes'] += len(body)
                item['seq'] = seq+1
            elif kind == 3:
                if seq != item['seq']: item['loss'] = True
                self._finish(item,json.loads(body))
            else:
                raise ValueError('frame_kind')
        except Exception as exc:
            self.stats['rejected' if isinstance(exc, ValueError) else 'write_errors'] += 1
            # A malformed packet or I/O failure must never yield a complete archive.
            item = self.active.get(aid)
            if item is not None and item['role'] == role:
                item['loss'] = True

    def sweep(self, idle_seconds=7200):
        for aid,item in list(self.active.items()):
            if time.monotonic()-item['touched'] > idle_seconds:
                item['file'].close()
                self.c.execute("UPDATE artifacts SET state='interrupted' WHERE artifact_id=?",(aid,))
                self.c.commit()
                del self.active[aid]

    def close(self):
        for item in self.active.values():
            item['file'].close()
        self.active.clear()
        self.c.close()

def decrypt(path, aid, key):
    """Authenticate every frame; return data only after a complete verified footer.

    Intended for explicit bounded offline export, never the request path.
    """
    cipher = AESGCM(key)
    chunks=[]; header=None; footer=None; expected=0
    with open(path,'rb') as f:
        if f.read(len(MAGIC)) != MAGIC: raise ValueError('file_magic')
        while True:
            kind=f.read(1)
            if not kind: break
            raw=f.read(FRAME.size)
            if len(raw)!=FRAME.size: raise ValueError('truncated_frame')
            seq,size,nonce=FRAME.unpack(raw)
            if size>40000: raise ValueError('oversized_frame')
            ciphertext=f.read(size)
            if len(ciphertext)!=size: raise ValueError('truncated_ciphertext')
            value=cipher.decrypt(nonce,ciphertext,aid.encode()+kind+struct.pack('!Q',seq))
            if footer is not None: raise ValueError('data_after_footer')
            if kind==b'H' and header is None and not chunks and seq==0:
                header=json.loads(value)
            elif kind==b'D' and header is not None:
                if seq!=expected: raise ValueError('sequence_gap')
                chunks.append(value); expected+=1
            elif kind==b'F' and header is not None and seq==expected:
                footer=json.loads(value)
            else: raise ValueError('frame_order')
    if not footer or footer.get('archive_state')!='complete': raise ValueError('archive_not_complete')
    body=b''.join(chunks)
    if footer['stored_bytes']!=len(body) or footer['stored_sha256']!=hashlib.sha256(body).hexdigest():
        raise ValueError('payload_digest')
    return header,body,footer
