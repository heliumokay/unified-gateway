"""Bounded observation of authoritative ledger rows; never a control input."""
from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
import time
import uuid

from run_event_export import SourceError, TOKEN, HASH, canonical, digest

PROTOCOL = 'run-state-observation/1'
READ_SECONDS = 0.1
MAX_BODY = 512 * 1024
MAX_ATTACHMENTS = 64

# SQL identifiers come exclusively from these static allowlists. No SELECT *,
# raw message, terminal_reason, actor identity, or arbitrary metadata JSON.
FIELDS = {
    'agent_runs': '''agent_run_id state created_at_ms updated_at_ms absolute_deadline_ms
        latest_step_ordinal superseded_by_agent_run_id'''.split(),
    'run_steps': '''run_step_id agent_run_id step_ordinal execution_state
        execution_owner_epoch primary_call_count act_start_count recovery_count
        candidate_hash active_attachment_epoch detach_grace_deadline_ms
        absolute_deadline_ms created_at_ms updated_at_ms lease_state'''.split(),
    'attachments': '''attachment_id run_step_id attachment_epoch state edge_transaction_id
        attached_at_ms detached_at_ms closed_at_ms last_delivered_event_offset fenced_by_epoch'''.split(),
    'run_step_rollovers': '''rollover_id agent_run_id from_run_step_id to_run_step_id
        expected_from_owner_epoch rollover_state parent_deadline_ms child_deadline_ms
        async_attach_deadline_ms lineage_sha256 created_at_ms updated_at_ms'''.split(),
    'delivery_records': '''run_step_id candidate_hash delivery_state spool_sha256 spool_bytes
        active_attachment_epoch started_at_ms confirmed_at_ms uncertain_at_ms receipt_hash expires_at_ms'''.split(),
    'validation_suspensions': '''run_step_id suspension_id semantic_incident_lineage_id
        suspension_kind suspension_generation resume_owner_epoch resume_owner_active
        resume_owner_claimed_at_ms resume_attempt_count resume_phase candidate_hash
        validation_spool_sha256 validation_spool_committed projection_hash control_disposition
        typed_error_code failure_class created_at_ms updated_at_ms expires_at_ms'''.split(),
    'control_publications': '''run_step_id control_id suspension_generation typed_error_code
        http_status resume_phase retry_scope retry_after_hint_ms delivery_state
        active_attachment_epoch event_offset started_at_ms delivered_at_ms uncertain_at_ms
        created_at_ms updated_at_ms'''.split(),
}
OPTIONAL = {
    'agent_runs': ['last_semantic_progress_at_ms', 'continuation_idle_deadline_ms'],
    'run_steps': ['compute_deadline_ms'],
}
INTEGER_FIELDS = frozenset('''created_at_ms updated_at_ms absolute_deadline_ms latest_step_ordinal
    step_ordinal execution_owner_epoch primary_call_count act_start_count recovery_count
    active_attachment_epoch detach_grace_deadline_ms attachment_epoch attached_at_ms
    detached_at_ms closed_at_ms last_delivered_event_offset fenced_by_epoch
    expected_from_owner_epoch parent_deadline_ms child_deadline_ms async_attach_deadline_ms
    spool_bytes started_at_ms confirmed_at_ms uncertain_at_ms expires_at_ms suspension_generation
    resume_owner_epoch resume_owner_active resume_owner_claimed_at_ms resume_attempt_count
    validation_spool_committed http_status retry_after_hint_ms event_offset delivered_at_ms
    last_semantic_progress_at_ms continuation_idle_deadline_ms compute_deadline_ms'''.split())
HASH_FIELDS = frozenset('candidate_hash spool_sha256 receipt_hash lineage_sha256 validation_spool_sha256 projection_hash'.split())
REF_COLUMNS = {'run_steps': 'authorized_spool_ref', 'delivery_records': 'authorized_spool_ref',
               'validation_suspensions': 'validation_spool_id'}


def project(row):
    if row is None:
        return None
    out = {}
    for key, value in dict(row).items():
        if key in REF_COLUMNS.values():
            if value is not None and (not isinstance(value, str) or len(value.encode()) > 4096):
                raise SourceError('invalid_reference')
            state = 'unset' if not value else ('scrubbed' if value.startswith('scrubbed:') else 'referenced')
            out['artifact_reference'] = {
                'reference_sha256': hashlib.sha256(value.encode()).hexdigest() if value else None,
                'recorded_state': state, 'authority': 'primary_ledger',
                'file_observation': 'not_observed', 'replay_availability': 'not_evaluated',
            }
        elif value is None:
            out[key] = None
        elif key in INTEGER_FIELDS:
            if type(value) is not int or not -(2**63) <= value < 2**63:
                raise SourceError('invalid_integer')
            out[key] = value
        elif isinstance(value, str) and (HASH if key in HASH_FIELDS else TOKEN).fullmatch(value):
            out[key] = value
        else:
            raise SourceError('invalid_scalar')
    return out


def read_snapshot(db_path, epoch, run_step_id):
    if not isinstance(run_step_id, str) or not TOKEN.fullmatch(run_step_id):
        raise SourceError('invalid_identifier')
    if not isinstance(epoch, str) or not TOKEN.fullmatch(epoch):
        raise SourceError('invalid_epoch')
    began_ms = time.time_ns() // 1_000_000
    deadline = time.monotonic() + READ_SECONDS
    path = Path(db_path).resolve(strict=True)
    before = path.stat()
    source_id = digest({'epoch': epoch, 'device': before.st_dev, 'inode': before.st_ino})
    c = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True, timeout=0.025, isolation_level=None)
    c.row_factory = sqlite3.Row
    try:
        c.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 128 * 1024)
        c.execute('PRAGMA query_only=ON')
        c.execute('PRAGMA trusted_schema=OFF')
        c.set_progress_handler(lambda: int(time.monotonic() >= deadline), 100)
        c.execute('BEGIN')
        if c.execute('PRAGMA application_id').fetchone()[0] != 0x43524731 or c.execute('PRAGMA user_version').fetchone()[0] != 3:
            raise SourceError('schema_identity')
        for table in (*FIELDS, 'run_events'):
            schema = c.execute('SELECT type,sql FROM sqlite_schema WHERE name=?', (table,)).fetchone()
            if schema is None or schema['type'] != 'table' or 'VIRTUAL' in schema['sql'].upper():
                raise SourceError('table_identity')
        # The first schema read above establishes one SQLite snapshot. Event
        # offsets are association boundaries, not versions of mutable rows.
        high = c.execute('SELECT COALESCE(MAX(rowid),0) FROM run_events').fetchone()[0]

        def rows(table, where, params, limit):
            columns = list(FIELDS[table])
            if table in OPTIONAL:
                present = {r['name'] for r in c.execute('PRAGMA table_info(' + table + ')')}
                columns += [col for col in OPTIONAL[table] if col in present]
            if table in REF_COLUMNS:
                columns.append(REF_COLUMNS[table])
            found = c.execute('SELECT ' + ','.join(columns) + ' FROM ' + table +
                              ' WHERE ' + where + ' LIMIT ?', (*params, limit + 1)).fetchall()
            if len(found) > limit:
                raise SourceError('row_budget')
            return [project(row) for row in found]

        def one(table, where, params):
            found = rows(table, where, params, 1)
            return found[0] if found else None

        step = one('run_steps', 'run_step_id=?', (run_step_id,))
        data = {'found': step is not None, 'run_step_id': run_step_id, 'run_step': step}
        if step is not None:
            run = one('agent_runs', 'agent_run_id=?', (step['agent_run_id'],))
            if run is None:
                raise SourceError('missing_parent_run')
            data.update({
                'agent_run': run,
                'attachments': sorted(rows('attachments', 'run_step_id=?', (run_step_id,), MAX_ATTACHMENTS),
                                      key=lambda r: (r['attachment_epoch'], r['attachment_id'])),
                'direct_rollovers': sorted(rows('run_step_rollovers', 'from_run_step_id=? OR to_run_step_id=?',
                                               (run_step_id, run_step_id), 2), key=lambda r: r['rollover_id']),
                'delivery_record': one('delivery_records', 'run_step_id=?', (run_step_id,)),
                'validation_suspension': one('validation_suspensions', 'run_step_id=?', (run_step_id,)),
                'control_publication': one('control_publications', 'run_step_id=?', (run_step_id,)),
            })
        offset = c.execute('SELECT COALESCE(MAX(event_offset),0) FROM run_events WHERE run_step_id=?', (run_step_id,)).fetchone()[0]
        c.execute('COMMIT')
    finally:
        c.close()
    after = path.stat()
    if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        raise SourceError('source_replaced')
    result = {
        'protocol': PROTOCOL, 'observation_id': uuid.uuid4().hex, 'source_id': source_id,
        'authority': 'primary_ledger', 'observation_started_at_ms': began_ms,
        'observation_finished_at_ms': time.time_ns() // 1_000_000,
        'visible_event_high_watermark': high, 'visible_step_event_offset': offset,
        'event_watermarks_are_snapshot_versions': False,
        'lineage_scope': 'direct_step_rollovers_and_outgoing_run_successor_reference',
        'projection_sha256': digest(data), 'snapshot': data,
        'file_observation': 'not_observed', 'replay_availability': 'not_evaluated',
    }
    if len(canonical(result).encode()) > MAX_BODY or time.monotonic() >= deadline:
        raise SourceError('read_budget')
    return result
