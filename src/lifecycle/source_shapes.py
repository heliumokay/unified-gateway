"""Pure, bounded validators for the two existing observation CLI protocols.

No runtime imports, credentials, files, subprocesses, network or control calls.
Unknown fields fail closed so new source output needs explicit schema review.
"""
import hashlib
import json
import re
from gate_query import NAME as GATE, source_id as gate_source_id, project as gate_project, validate_coverage as validate_gate_coverage

MAX_BODY = 524288
TOKEN = re.compile(r'[A-Za-z0-9._:/-]{1,256}')
HASH = re.compile(r'[a-f0-9]{64}')
SOURCES = {'primary_ledger'}
COMPONENTS = {'primary_lifecycle','inbound_lifecycle'}
SELECTORS = {'request_hash','edge_transaction_id','request_id','agent_run_id','run_step_id'}
DETAIL_KEYS = set('''terminal_state phase kind mode delivery_state replayable
edge_transaction_id attachment_id attachment_epoch control_id typed_error_code retry_scope
rollover_id from_run_step_id to_run_step_id publication_id candidate_hash spool_sha256
last_delivered_event_offset publication_authorized_event_offset after_primary_inbound_close
terminal_reason decision reason_code observation_class effect_class rule_version tool_call_id_sha256 authorized_fingerprint_sha256 transcript_fingerprint_sha256 result_sha256 input_sha256 output_sha256 request_hash effect_projection_sha256 observed_tool_count latency_ms http_status route context_mode transaction_id response_status opened_at_ms closed_at_ms request_id_origin hop_ordinal
authorized_event_offset reattached primary_transaction_id'''.split())
FACT_KEYS = set('''fact_seq fact_id source source_id source_rowid source_sha256 fact_class fact_type
source_component source_authority occurred_at_ms recorded_at_ms edge_transaction_id
request_id request_id_origin request_hash agent_run_id run_step_id attachment_id
attachment_epoch ledger_event_offset payload_sha256 schema_version details relationship_to_selector'''.split())
FACT_INTS = {'fact_seq','source_rowid','occurred_at_ms','recorded_at_ms','attachment_epoch','ledger_event_offset'}
FACT_HASHES = {'fact_id','source_id','source_sha256','request_hash','payload_sha256'}
SOURCE_KEYS = set('''cursor high_watermark last_success_ms last_reconciled_ms failures source_id
source_mode status reconciliation_in_progress last_success_age_ms cursor_distance stale'''.split())
PRODUCER_COUNTERS = set('''pid started_at_ms generated_at_ms queue_depth intake_facts_written_total
intake_facts_duplicates_total intake_facts_dropped_total intake_facts_write_error_total
intake_facts_enqueue_error_total status_write_error_total'''.split())
PRODUCER_KEYS = PRODUCER_COUNTERS | {'schema','producer_instance_id','producer_state','enabled',
                                    'worker_alive','last_successful_commit_at_ms'}
PRODUCER_REASONS = {'producer_observation_missing','producer_observation_invalid','producer_observation_unavailable',
    'producer_report_stale','producer_clock_ahead','producer_stopped','producer_disabled',
    'producer_worker_not_alive','producer_queue_pending','producer_errors_or_drops_reported'}
SNAPSHOT_FIELDS = {
    'agent_run': '''agent_run_id state created_at_ms updated_at_ms absolute_deadline_ms
        latest_step_ordinal superseded_by_agent_run_id'''.split(),
    'run_step': '''run_step_id agent_run_id step_ordinal execution_state execution_owner_epoch
        primary_call_count act_start_count recovery_count candidate_hash active_attachment_epoch
        detach_grace_deadline_ms absolute_deadline_ms created_at_ms updated_at_ms lease_state'''.split(),
    'attachment': '''attachment_id run_step_id attachment_epoch state edge_transaction_id attached_at_ms
        detached_at_ms closed_at_ms last_delivered_event_offset fenced_by_epoch'''.split(),
    'rollover': '''rollover_id agent_run_id from_run_step_id to_run_step_id expected_from_owner_epoch
        rollover_state parent_deadline_ms child_deadline_ms async_attach_deadline_ms lineage_sha256
        created_at_ms updated_at_ms'''.split(),
    'delivery_record': '''run_step_id candidate_hash delivery_state spool_sha256 spool_bytes
        active_attachment_epoch started_at_ms confirmed_at_ms uncertain_at_ms receipt_hash expires_at_ms'''.split(),
    'validation_suspension': '''run_step_id suspension_id semantic_incident_lineage_id suspension_kind
        suspension_generation resume_owner_epoch resume_owner_active resume_owner_claimed_at_ms
        resume_attempt_count resume_phase candidate_hash validation_spool_sha256 validation_spool_committed
        projection_hash control_disposition typed_error_code failure_class created_at_ms updated_at_ms expires_at_ms'''.split(),
    'control_publication': '''run_step_id control_id suspension_generation typed_error_code http_status
        resume_phase retry_scope retry_after_hint_ms delivery_state active_attachment_epoch event_offset
        started_at_ms delivered_at_ms uncertain_at_ms created_at_ms updated_at_ms'''.split(),
}
SNAPSHOT_OPTIONAL = {'agent_run': {'last_semantic_progress_at_ms','continuation_idle_deadline_ms'},
                     'run_step': {'compute_deadline_ms'}}
SNAPSHOT_INTS = set('''created_at_ms updated_at_ms absolute_deadline_ms latest_step_ordinal
step_ordinal execution_owner_epoch primary_call_count act_start_count recovery_count
active_attachment_epoch detach_grace_deadline_ms attachment_epoch attached_at_ms detached_at_ms
closed_at_ms last_delivered_event_offset fenced_by_epoch expected_from_owner_epoch parent_deadline_ms
child_deadline_ms async_attach_deadline_ms spool_bytes started_at_ms confirmed_at_ms uncertain_at_ms
expires_at_ms suspension_generation resume_owner_epoch resume_owner_active resume_owner_claimed_at_ms
resume_attempt_count validation_spool_committed http_status retry_after_hint_ms event_offset delivered_at_ms
last_semantic_progress_at_ms continuation_idle_deadline_ms compute_deadline_ms'''.split())
SNAPSHOT_HASHES = set('candidate_hash spool_sha256 receipt_hash lineage_sha256 validation_spool_sha256 projection_hash'.split())
ARTIFACT_ROWS = {'run_step','delivery_record','validation_suspension'}


def check(condition):
    if not condition:
        raise ValueError('source_shape_invalid')


def shape(value, required, optional=()):
    check(type(value) is dict and set(required) <= set(value) <= set(required) | set(optional))


def integer(value, *, nullable=False, unsigned=False):
    return value is None and nullable or type(value) is int and (0 if unsigned else -(2**63)) <= value < 2**63


def token(value, *, nullable=False):
    return value is None and nullable or type(value) is str and TOKEN.fullmatch(value) is not None


def hash_value(value, *, nullable=False):
    return value is None and nullable or type(value) is str and HASH.fullmatch(value) is not None


def choices(value, values):
    return type(value) is str and value in values


def tokens(value, maximum):
    check(type(value) is list and len(value) <= maximum and all(token(v) for v in value))
    check(len(value) == len(set(value)))


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()


def producer(value, health):
    shape(value, {'status','observed_at_ms'}, {'report'})
    check(choices(value['status'], {'observed','missing','invalid','unavailable'}))
    check(integer(value['observed_at_ms'],nullable=True,unsigned=True))
    if value['status'] == 'observed':
        check(value['observed_at_ms'] is not None)
        report = value.get('report'); shape(report, PRODUCER_KEYS)
        check(report['schema'] == 'intake-producer-status/1')
        check(type(report['producer_instance_id']) is str and re.fullmatch('[a-f0-9]{32}',report['producer_instance_id']))
        check(choices(report['producer_state'], {'running','stopped'}))
        check(all(integer(report[k],unsigned=True) for k in PRODUCER_COUNTERS))
        check(all(type(report[k]) is bool for k in ('enabled','worker_alive')))
        check(integer(report['last_successful_commit_at_ms'],nullable=True,unsigned=True))
    else:
        check('report' not in value)
    shape(health, {'activity','degraded','report_age_ms','observation_age_ms','reasons'})
    check(choices(health['activity'], {'not_required','not_observed','stale_report','degraded_report','recent_report'}))
    check(type(health['degraded']) is bool)
    check(all(integer(health[k],nullable=True,unsigned=True) for k in ('report_age_ms','observation_age_ms')))
    tokens(health['reasons'],len(PRODUCER_REASONS))
    check(set(health['reasons']) <= PRODUCER_REASONS)


def sources(value):
    check(type(value) is dict and SOURCES <= set(value) <= SOURCES | {'intake_live',GATE} | COMPONENTS)
    for name, row in value.items():
        if name in COMPONENTS:
            shape(row, {'source_id','source_epoch','source_mode','status','cursor','high_watermark','cursor_distance',
                'last_success_ms','last_success_age_ms','stale','reconciliation_in_progress','capture_incomplete',
                'dropped_lower_bound','counter_semantics','authority'})
            check(hash_value(row['source_id'],nullable=True))
            epoch=row['source_epoch']
            check((epoch is None and row['source_id'] is None) or (type(epoch) is str and re.fullmatch('[a-f0-9]{32}',epoch) and
                row['source_id']==hashlib.sha256(('component-lifecycle/1:'+name.removesuffix('_lifecycle')+':'+epoch).encode()).hexdigest()))
            check(row['source_mode']=='ephemeral' and row['authority']=='sideband_observation' and row['counter_semantics']=='lower_bound')
            check(choices(row['status'],{'ok','unavailable','new'}))
            check(all(integer(row[k],unsigned=True) for k in ('cursor','high_watermark','cursor_distance','last_success_ms')))
            check(all(integer(row[k],unsigned=True,nullable=True) for k in ('last_success_age_ms','dropped_lower_bound')))
            check(all(type(row[k]) is bool for k in ('stale','reconciliation_in_progress','capture_incomplete')))
            continue
        shape(row, SOURCE_KEYS | ({'source_epoch'} if name == GATE else {'producer_observation','producer_health'} if name == 'intake_live' else set()))
        check(hash_value(row['source_id'],nullable=name == GATE))
        if name == GATE:
            check((row['source_id'] is None and row['source_epoch'] is None) or row['source_id'] == gate_source_id(row['source_epoch']))
        modes = {'ephemeral'} if name == GATE else {'live','sealed_snapshot'} if name == 'intake_live' else {'live'} if name == 'primary_ledger' else {'sealed_snapshot'}
        check(choices(row['source_mode'],modes) and choices(row['status'],{'ok','unavailable','new'}))
        check(all(integer(row[k],unsigned=True) for k in ('cursor','high_watermark','last_success_ms','last_reconciled_ms','failures','cursor_distance')))
        check(integer(row['last_success_age_ms'],nullable=True,unsigned=True))
        check(all(type(row[k]) is bool for k in ('reconciliation_in_progress','stale')))
        if name == 'intake_live': producer(row['producer_observation'],row['producer_health'])


def coverage(value):
    shape(value, {'g4_semantic_evidence','intake','live_intake','intake_producer_activity',
                  'complete_lineage','mutable_control_state','intake_pre_persistence_loss_recoverable','freshness'})
    check(choices(value['g4_semantic_evidence'], {'not_collected','candidate_evaluate_observations'}) and value['mutable_control_state'] == 'not_collected')
    check(value['complete_lineage'] is False and value['intake_pre_persistence_loss_recoverable'] is False)
    check(choices(value['intake'], {'live_current_deployment','not_observed'}))
    check(choices(value['live_intake'], {'live_source','retained_snapshot','not_configured'}))
    check(choices(value['intake_producer_activity'], {'not_observed','recent_report','stale_report','degraded_report'}))
    check(choices(value['freshness'], {'degraded','caught_up_at_last_poll'}))


def fact(value, source_map, upper):
    check(type(value) is dict)
    is_primary = value.get('source') == 'primary_ledger'
    shape(value, FACT_KEYS | ({'original_event_class','classification_authority'} if is_primary else set()))
    if value['source'] == GATE:
        check(GATE in source_map)
        gate_project(value, value['details'])
        check(0 < value['fact_seq'] <= upper and integer(value['recorded_at_ms'],unsigned=True) and hash_value(value['fact_id']))
        check(choices(value['relationship_to_selector'], {'direct_edge','shared_run_step_context','direct_selector'}))
        return
    for key, v in value.items():
        if key == 'details':
            shape(v, set(), DETAIL_KEYS)
            check(all(x is None or type(x) is bool or integer(x) or token(x) for x in v.values()))
        elif key in FACT_INTS:
            check(integer(v,nullable=key in {'attachment_epoch','ledger_event_offset'}))
        elif key in FACT_HASHES:
            check(hash_value(v,nullable=key in {'request_hash','payload_sha256'}))
        else:
            check(token(v,nullable=key in {'edge_transaction_id','request_id','request_id_origin','agent_run_id','run_step_id','attachment_id'}))
    check(0 < value['fact_seq'] <= upper and value['source_rowid'] > 0)
    check(value['source'] in source_map)
    if value['source'] not in COMPONENTS:check(value['source_id'] == source_map[value['source']]['source_id'])
    check(choices(value['relationship_to_selector'], {'direct_edge','shared_run_step_context','direct_selector'}))
    if is_primary:
        check(value['source_component'] == 'primary_ledger' and value['source_authority'] == 'ledger_replica')
        check(value['schema_version'] == 'lifecycle-projection/1' and value['classification_authority'] == 'projection_only')
        check(choices(value['fact_class'], {'delivery','control','review','execution'}))
        check(token(value['run_step_id']) and token(value['agent_run_id']))
        check(integer(value['ledger_event_offset'],unsigned=True) and value['ledger_event_offset'] > 0)
    elif value['source'] in COMPONENTS:
        check(value['source_component']+'_lifecycle'==value['source'] and value['source_authority']=='sideband_observation')
        check(value['schema_version']=='component-lifecycle-fact/1' and value['fact_class']=='observation')
        check(choices(value['fact_type'], {'ADMISSION_OBSERVED','TOOL_OBSERVATION','EFFECT_PROGRESS_OBSERVED'} if value['source']=='primary_lifecycle' else {'INTAKE_POLICY_OBSERVED','CONTEXT_TRANSFORM_OBSERVED'}))
    else:
        check(value['source_component'] == 'inbound' and value['source_authority'] == 'sideband_observation')
        check(choices(value['schema_version'], {'intake-fact/1','intake-fact/2'}) and value['fact_class'] == 'intake')
        check(choices(value['fact_type'], {'INTAKE_OPENED','INTAKE_CLOSED'}))
        check(value['request_id_origin'] is None or choices(value['request_id_origin'], {'client_supplied','gateway_generated','unknown'}))


def validate_history(value, selector, view, limit):
    try:
        check(type(selector) is list and len(selector) == 2 and choices(selector[0],SELECTORS) and token(selector[1]))
        check(choices(view, {'timeline','execution','control','delivery'}) and type(limit) is int and 1 <= limit <= 200)
        shape(value, {'protocol','behavior_authority','control_read_path','query_started_at_ms','sources','coverage',
            'absence_means','causal_order_proven','selector','view','snapshot_fact_seq','display_order','matched_edges',
            'direct_run_steps','facts','returned','has_more','next_cursor'}, {'gate_coverage','component_coverage'})
        check(value['protocol'] == 'lifecycle-query/1' and value['behavior_authority'] is False
              and value['control_read_path'] is False and value['causal_order_proven'] is False)
        check(value['absence_means'] == 'no_matching_projected_facts')
        check(value['display_order'] == 'occurred_at_ms_then_projection_sequence_not_causality')
        check(value['selector'] == {selector[0]:selector[1]} and value['view'] == view)
        check(integer(value['query_started_at_ms'],unsigned=True) and integer(value['snapshot_fact_seq'],unsigned=True))
        sources(value['sources']); coverage(value['coverage'])
        check(('gate_coverage' in value) == (GATE in value['sources']))
        check(value['coverage']['g4_semantic_evidence'] == ('candidate_evaluate_observations' if GATE in value['sources'] else 'not_collected'))
        if 'gate_coverage' in value: validate_gate_coverage(value['gate_coverage'])
        check(('component_coverage' in value)==bool(COMPONENTS & set(value['sources'])))
        if 'component_coverage' in value:
            cc=value['component_coverage'];shape(cc,{'gaps','has_more','absence_before_begin'})
            check(cc['absence_before_begin']=='unknown' and type(cc['has_more']) is bool and type(cc['gaps']) is list and len(cc['gaps'])<=100)
            for gap in cc['gaps']:
                shape(gap,{'source_name','source_id','reason','first_seq','last_seq','observed_at_ms'})
                check(gap['source_name'] in COMPONENTS and hash_value(gap['source_id']))
                check(choices(gap['reason'],{'epoch_unknown_tail','epoch_unread_tail','before_first_observation_unknown','capture_incomplete','window_expired'}))
                check(all(integer(gap[k],unsigned=True,nullable=k!='observed_at_ms') for k in ('first_seq','last_seq','observed_at_ms')))
        tokens(value['matched_edges'],32); tokens(value['direct_run_steps'],32)
        check(type(value['facts']) is list and len(value['facts']) <= limit)
        check(type(value['returned']) is int and value['returned'] == len(value['facts']))
        check(type(value['has_more']) is bool)
        cursor = value['next_cursor']
        check((value['has_more'] and type(cursor) is str and re.fullmatch(r'[A-Za-z0-9_=-]{1,4096}',cursor) is not None and bool(value['facts']))
              or (not value['has_more'] and cursor is None))
        for row in value['facts']: fact(row,value['sources'],value['snapshot_fact_seq'])
        check(len({f['fact_id'] for f in value['facts']}) == len(value['facts']))
        positions = [(f['occurred_at_ms'],f['fact_seq']) for f in value['facts']]
        check(positions == sorted(positions) and len(set(positions)) == len(positions))
        check(len(canonical(value)) <= MAX_BODY)
        return value
    except Exception:
        raise ValueError('history_shape_invalid') from None


def artifact(value):
    shape(value, {'reference_sha256','recorded_state','authority','file_observation','replay_availability'})
    check(hash_value(value['reference_sha256'],nullable=True))
    check(choices(value['recorded_state'], {'unset','scrubbed','referenced'}))
    check(value['authority'] == 'primary_ledger' and value['file_observation'] == 'not_observed'
          and value['replay_availability'] == 'not_evaluated')


def snapshot_row(value, kind):
    required = set(SNAPSHOT_FIELDS[kind]) | ({'artifact_reference'} if kind in ARTIFACT_ROWS else set())
    shape(value,required,SNAPSHOT_OPTIONAL.get(kind,set()))
    for key, v in value.items():
        if key == 'artifact_reference': artifact(v)
        elif key in SNAPSHOT_INTS: check(integer(v,nullable=True))
        elif key in SNAPSHOT_HASHES: check(hash_value(v,nullable=True))
        else: check(token(v,nullable=True))


def validate_snapshot(value, run_step_id):
    try:
        check(token(run_step_id))
        shape(value, {'protocol','observation_id','source_id','authority','observation_started_at_ms',
            'observation_finished_at_ms','visible_event_high_watermark','visible_step_event_offset',
            'event_watermarks_are_snapshot_versions','lineage_scope','projection_sha256','snapshot',
            'file_observation','replay_availability'})
        check(value['protocol'] == 'run-state-observation/1' and value['authority'] == 'primary_ledger')
        check(type(value['observation_id']) is str and re.fullmatch('[a-f0-9]{32}',value['observation_id']))
        check(hash_value(value['source_id']) and hash_value(value['projection_sha256']))
        check(all(integer(value[k],unsigned=True) for k in ('observation_started_at_ms','observation_finished_at_ms',
            'visible_event_high_watermark','visible_step_event_offset')))
        check(value['event_watermarks_are_snapshot_versions'] is False)
        check(value['lineage_scope'] == 'direct_step_rollovers_and_outgoing_run_successor_reference')
        check(value['file_observation'] == 'not_observed' and value['replay_availability'] == 'not_evaluated')
        data = value['snapshot']; check(type(data) is dict and type(data.get('found')) is bool)
        base = {'found','run_step_id','run_step'}
        if not data['found']:
            shape(data,base); check(data['run_step'] is None)
        else:
            shape(data,base | {'agent_run','attachments','direct_rollovers','delivery_record','validation_suspension','control_publication'})
            snapshot_row(data['run_step'],'run_step'); snapshot_row(data['agent_run'],'agent_run')
            check(data['run_step']['run_step_id'] == run_step_id)
            check(token(data['agent_run']['agent_run_id']) and data['run_step']['agent_run_id'] == data['agent_run']['agent_run_id'])
            for key,kind,maximum in [('attachments','attachment',64),('direct_rollovers','rollover',2)]:
                rows = data[key]; check(type(rows) is list and len(rows) <= maximum)
                for row in rows:
                    snapshot_row(row,kind)
                    if key == 'attachments': check(row['run_step_id'] == run_step_id)
                    else: check(run_step_id in (row['from_run_step_id'],row['to_run_step_id']))
                identity = 'attachment_id' if key == 'attachments' else 'rollover_id'
                check(all(token(row[identity]) for row in rows) and len({row[identity] for row in rows}) == len(rows))
            for key in ('delivery_record','validation_suspension','control_publication'):
                if data[key] is not None:
                    snapshot_row(data[key],key); check(data[key]['run_step_id'] == run_step_id)
        check(data['run_step_id'] == run_step_id)
        check(hashlib.sha256(canonical(data)).hexdigest() == value['projection_sha256'])
        check(len(canonical(value)) <= MAX_BODY)
        return value
    except Exception:
        raise ValueError('snapshot_shape_invalid') from None
