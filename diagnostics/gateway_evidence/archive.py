"""Independent GRAFILE1 authentication; no production storage/parser imports.

The caller supplies protected bytes and the key locally under the archive UID.
Only the separate private return value may contain bytes; never serialize it.
Authenticated incomplete captures remain incomplete, not silently repaired.
"""
import hashlib
import json
import re
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from .wire import digest, strict_json

VERSION = 'cd1-reference-archive/1'
STAGES = {
    'inbound': {'cursor_request', 'cursor_response', 'normalized_request', 'normalized_response'},
    'primary': {'primary_received', 'primary_request', 'authorized_output',
                'primary_backend_request', 'primary_backend_response'},
}
ID_FIELDS = ('edge_transaction_id', 'request_id', 'transaction_id', 'run_step_id')
FOOTER_KEYS = {'chunks', 'bytes', 'loss', 'observed_complete', 'termination',
               'status', 'archive_state', 'stored_bytes', 'stored_sha256'}


def authenticate(blob, index, key):
    """Return (public receipt, private complete body or None). No I/O or writes."""
    out = {'validator_version': VERSION, 'format': 'GRAFILE1',
           'archive_integrity': 'unknown', 'capture_outcome': 'unknown',
           'index_binding': 'unknown', 'issues': [], 'body_available': False}
    def reject(rule, frame=None):
        out['issues'].append({'rule_id': rule, 'frame_ordinal': frame})
    if not isinstance(blob, bytes) or not isinstance(index, dict):
        reject('archive_input_type'); return out, None
    out['file_sha256'] = hashlib.sha256(blob).hexdigest()
    aid = index.get('artifact_id')
    if not isinstance(aid, str) or not re.fullmatch('[0-9a-f]{32}', aid):
        reject('artifact_identity_invalid'); return out, None
    out['artifact_id'] = aid
    if not blob.startswith(b'GRAFILE1'):
        reject('archive_format_not_supported'); return out, None
    if not isinstance(key, bytes) or len(key) not in (16, 24, 32):
        reject('archive_key_unavailable'); return out, None
    cipher = AESGCM(key)
    header, footer, chunks = None, None, []
    pos, ordinal, previous_seq, gap = 8, 0, -1, False
    try:
        while pos < len(blob):
            if footer is not None:
                reject('bytes_after_footer', ordinal); break
            # kind (1), sequence (8), ciphertext length (4), nonce (12).
            if len(blob) - pos < 25:
                reject('truncated_frame_header', ordinal); break
            kind = blob[pos:pos+1]
            seq = int.from_bytes(blob[pos+1:pos+9], 'big')
            size = int.from_bytes(blob[pos+9:pos+13], 'big')
            nonce = blob[pos+13:pos+25]
            pos += 25
            if size < 16 or size > 40000:
                reject('ciphertext_frame_size_invalid', ordinal); break
            if len(blob) - pos < size:
                reject('truncated_ciphertext', ordinal); break
            clear = cipher.decrypt(nonce, blob[pos:pos+size], aid.encode('ascii')+kind+seq.to_bytes(8, 'big'))
            pos += size
            if kind == b'H' and ordinal == 0 and seq == 0:
                header = strict_json(clear.decode('utf-8'))
                if not isinstance(header, dict):
                    reject('header_not_object', ordinal); break
            elif kind == b'D' and header is not None:
                if seq <= previous_seq:
                    reject('nonmonotonic_data_sequence', ordinal); break
                gap |= seq != previous_seq + 1
                previous_seq = seq
                if not clear or len(clear) > 32768:
                    reject('data_chunk_size_invalid', ordinal); break
                chunks.append(clear)
            elif kind == b'F' and header is not None and seq == previous_seq+1:
                footer = strict_json(clear.decode('utf-8'))
                if not isinstance(footer, dict):
                    reject('footer_not_object', ordinal); break
            else:
                reject('frame_order_or_kind_invalid', ordinal); break
            ordinal += 1
    except InvalidTag:
        reject('aead_authentication_failed', ordinal)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        reject('authenticated_json_invalid', ordinal)
    out['authenticated_frames'] = ordinal
    if out['issues']:
        out['archive_integrity'] = 'invalid'; return out, None
    if header is None or footer is None:
        reject('authenticated_footer_missing')
        out['archive_integrity'] = 'incomplete'; return out, None
    if set(footer) != FOOTER_KEYS:
        reject('footer_schema_not_supported'); return out, None
    integer_fields = ('chunks', 'bytes', 'stored_bytes')
    if any(type(footer[k]) is not int or footer[k] < 0 for k in integer_fields):
        reject('footer_counters_invalid')
    if any(type(footer[k]) is not bool for k in ('loss', 'observed_complete')):
        reject('footer_flags_invalid')
    if footer['archive_state'] not in ('complete', 'incomplete'):
        reject('footer_state_invalid')
    if footer['termination'] not in ('returned', 'app_returned', 'app_or_transport_exception'):
        reject('footer_termination_invalid')
    if footer['status'] is not None and (type(footer['status']) is not int or not 100 <= footer['status'] <= 599):
        reject('footer_status_invalid')
    metadata = header.get('metadata')
    if not isinstance(metadata, dict):
        reject('header_metadata_invalid'); metadata = {}
    role, stage = header.get('role'), header.get('stage')
    if not isinstance(role, str) or not isinstance(stage, str) or stage not in STAGES.get(role, set()):
        reject('header_owner_stage_invalid')
    instance = header.get('producer_instance')
    if not isinstance(instance, str) or not re.fullmatch('[0-9a-f]{32}', instance):
        reject('header_producer_invalid')
    body = b''.join(chunks)
    body_hash = hashlib.sha256(body).hexdigest()
    if footer['stored_bytes'] != len(body) or footer['stored_sha256'] != body_hash:
        reject('authenticated_body_summary_mismatch')
    complete = footer['archive_state'] == 'complete'
    if complete and (gap or footer['loss'] is not False or footer['observed_complete'] is not True or
                     footer['chunks'] != len(chunks) or footer['bytes'] != len(body)):
        reject('complete_capture_contradiction')
    # Bind authenticated header AND footer to every relevant index field.
    expected = {'role': role, 'stage': stage, 'producer_instance': instance,
                'state': footer['archive_state'], 'bytes': len(body),
                'sha256': body_hash, 'file_sha256': out['file_sha256']}
    expected.update({k: metadata.get(k) for k in ID_FIELDS})
    for field, value in expected.items():
        if field not in index or type(index[field]) is not type(value) or index[field] != value:
            reject('index_'+field+'_mismatch')
    for field, value in [('metadata', metadata), ('footer', footer)]:
        try:
            decoded = strict_json(index[field]) if isinstance(index.get(field), str) else index[field]
            if digest(decoded) != digest(value):
                reject('index_'+field+'_mismatch')
        except (KeyError, ValueError, TypeError, UnicodeError, RecursionError):
            reject('index_'+field+'_invalid')
    out.update(body_sha256=body_hash, stored_bytes=len(body), data_chunks=len(chunks),
               sequence_gap_observed=gap, authenticated_header_sha256=digest(header),
               authenticated_footer_sha256=digest(footer))
    if out['issues']:
        out['archive_integrity'] = 'invalid'; out['index_binding'] = 'invalid'; return out, None
    out.update(archive_integrity='authenticated', index_binding='verified',
               archive_state=footer['archive_state'], role=role, stage=stage,
               observed_complete=footer['observed_complete'], loss=footer['loss'],
               termination=footer['termination'], http_status=footer['status'],
               identity_hashes={k: digest(metadata[k]) for k in ID_FIELDS if k in metadata})
    known_outcomes = {'response_eof','read_interrupted','buffer_limit','headers_unavailable'}
    out['capture_outcome'] = metadata.get('capture_outcome') if metadata.get('capture_outcome') in known_outcomes else 'not_observed'
    out['body_available'] = complete
    return out, body if complete else None
