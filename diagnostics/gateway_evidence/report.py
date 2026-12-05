"""Pure report composition. No control imports, stores, execution or replay."""
from .wire import digest, token

VERSION='cd1-evidence-report/1'
COVERAGE={'covered','missing','not_supported','not_applicable','unknown'}
IDENTITIES={'artifact_id','request_id','edge_transaction_id','run_step_id','transaction_id','agent_run_id','attachment_id'}
NUMBERS={'event_offset','attachment_epoch','execution_owner_epoch','primary_call_count','act_start_count','recovery_count',
         'active_attachment_epoch','created_at_ms','updated_at_ms','attached_at_ms','detached_at_ms','closed_at_ms',
         'fenced_by_epoch','last_delivered_event_offset','absolute_deadline_ms','compute_deadline_ms',
         'started_at_ms','confirmed_at_ms','uncertain_at_ms','expires_at_ms','spool_bytes','fact_seq','ledger_event_offset','occurred_at_ms','recorded_at_ms'}
ENUMS={'execution_state','state','delivery_state','event_type','event_class','lease_state','terminal_reason','role','stage',
       'fact_type','fact_class','source','source_authority','source_component','schema_version','request_id_origin'}
HASHES={'candidate_hash','spool_sha256','payload_sha256','receipt_hash','source_sha256','request_hash','fact_id','source_id'}
DETAILS={'terminal_state','terminal_reason','permanent_execution_proof','phase','kind','mode','delivery_state',
         'typed_error_code','retry_scope','control_id','publication_id','publication_authorized_event_offset',
         'authorized_event_offset','capture_outcome','enforcement_mode','decision','reason_code',
         'observation_class','effect_class','rule_version','tool_call_id_sha256','authorized_fingerprint_sha256',
         'transcript_fingerprint_sha256','result_sha256','input_sha256','output_sha256','effect_projection_sha256',
         'observed_tool_count','latency_ms','route','context_mode','http_status','transaction_id'}


def safe_row(row):
    out={}
    for key in IDENTITIES|NUMBERS|ENUMS|HASHES:
        if key not in row:continue
        value=row[key]
        if value is None:out[key]=None
        elif key in NUMBERS:
            if type(value) is int:out[key]=value
        elif token(value) is not None:out[key]=value
        else:out[key+'_sha256']=digest(value)
    return out


def compose(query, snapshots, analyzed_artifacts, *, rules_hash, baseline_hash, verifier_hash, run_kind):
    """analyzed_artifacts are generated locally by the independent readers.

    No arbitrary summaries are treated as authenticated raw bytes. Receipt and
    authentication status stay attached to each record. Missing stores remain
    unknown even if another store has matching hashes or close timestamps.
    """
    kind,value=query
    allowed={'request_id','edge_transaction_id','run_step_id','transaction_id','artifact_id','external_reference'}
    if kind not in allowed or not isinstance(value,str) or not value or len(value)>256:
        raise ValueError('invalid_report_selector')
    r={'report_version':VERSION,'rules_hash':rules_hash,'baseline_manifest_hash':baseline_hash,'verifier_hash':verifier_hash,
       'run_kind':run_kind,'query_scope':{'selector':kind,'value':token(value),'value_sha256':digest(value),
       'association_basis':'explicit_stored_identifiers_only','atomic_across_sources':False},
       'association':{'status':'unmapped','external_reference':'not_observed',
          'external_reference_provenance':{'namespace':'not_observed','observed_by':'not_observed','trust':'unknown'}},
       'source_watermarks':[],'coverage':[],'attempts':[],'steps':[],'publications':[],
       'responses':[],'artifacts':[],'tool_links':[],'replay_windows':[],'facts':[],'control_events':[],'admission_observations':[],'backend_exchanges':[],
       'proof_levels':{},'findings':[],'unknowns':[],'receipts':[],
       'production_modified':False,'behavior_authority':False}
    ledger=snapshots.get('ledger',{});metadata=snapshots.get('metadata',{})
    for source in ('archive','ledger','metadata'):
        snap=snapshots.get(source,{})
        known=snap.get('status')=='observed'
        r['coverage'].append({'domain':source+'_query','state':'covered' if known else 'unknown',
                              'scope':'selected_snapshot_rows','source_identity':snap.get('source_identity')})
        r['source_watermarks'].append({k:snap[k] for k in ('source','source_identity','started_at_ms','finished_at_ms','watermark','status','row_counts','schema_version','snapshot_sha256') if k in snap})
        r['source_watermarks'][-1]['producer_and_collector_health'] = [v for t in ('collector_cursors','producers') for v in snap.get('rows',{}).get(t,[]) if 'source_health' in v]
        r['source_watermarks'][-1]['component_coverage'] = snap.get('rows',{}).get('component_coverage',[])
        r['source_watermarks'][-1]['optional_source_tables'] = snap.get('optional_tables',{})
        for issue in snap.get('issues',[]):r['unknowns'].append({'source':source,'reason':token(issue)})
        if not known:r['unknowns'].append({'source':source,'reason':'source_not_fully_observed'})
    rows=ledger.get('rows',{})
    for target, entries in [('facts',metadata.get('rows',{}).get('facts',[])), ('control_events',rows.get('run_events',[]))]:
        for entry in entries:
            item=safe_row(entry)
            if isinstance(entry.get('details'),dict):
                item['details']={k:v for k,v in entry['details'].items() if k in DETAILS and (v is None or type(v) in (int,bool) or token(v))}
            r[target].append(item)
    r['attempts']=[safe_row(v) for v in rows.get('attachments',[])]
    r['steps']=[safe_row(v) for v in rows.get('run_steps',[])]
    r['replay_windows']=[{**safe_row(v),'observation_boundary':'primary_delivery_record',
                          'client_acknowledgement':'unknown','archive_replay_authority':False,
                          'currently_replayable':'not_evaluated_by_readonly_report'} for v in rows.get('delivery_records',[])]
    for event in rows.get('run_events',[]):
        if event.get('event_type') in ('PUBLICATION_AUTHORIZED','AUTHORIZED_PAYLOAD_READY'):
            r['publications'].append({**safe_row(event),'authority':'existing_primary_ledger'})
    for artifact in analyzed_artifacts:
        r['artifacts'].append(artifact)
        if artifact.get('wire') is not None:
            r['responses'].append({'artifact_id':artifact.get('artifact_id'),'stage':artifact.get('stage'),
                'archive_integrity':artifact.get('integrity',{}).get('archive_integrity','unknown'),
                'capture_outcome':artifact.get('integrity',{}).get('capture_outcome','unknown'),
                'protocol_validation':artifact['wire'].get('protocol_validation','unknown'),
                'parameter_validation':artifact['wire'].get('parameter_validation','unknown'),
                'error_events':artifact['wire'].get('error_events',[]),
                'client_acknowledgement':'unknown','task_outcome':'unknown'})
        transcript=artifact.get('transcript',{})
        if transcript:
            for link in transcript.get('tool_results',[]):
                output={'artifact_id':artifact.get('artifact_id'),**link}
                edge=artifact.get('identities',{}).get('edge_transaction_id')
                eligible=(artifact.get('integrity',{}).get('index_binding')=='verified' and
                          artifact.get('integrity',{}).get('archive_integrity')=='authenticated' and
                          artifact.get('stage') in ('primary_request','primary_received') and edge and
                          link.get('transcript_link')=='exact_prior_call')
                observations=[f for f in r['facts'] if eligible and f.get('source')=='primary_lifecycle' and
                    f.get('source_component')=='primary' and f.get('schema_version')=='component-lifecycle-fact/1' and
                    f.get('source_authority')=='sideband_observation' and f.get('fact_type')=='TOOL_OBSERVATION' and
                    f.get('edge_transaction_id')==edge and f.get('details',{}).get('rule_version')=='verified-graph-result/1' and
                    f.get('details',{}).get('tool_call_id_sha256')==link.get('tool_call_id_sha256') and
                    isinstance(link.get('action_fingerprint_sha256'),str) and
                    f.get('details',{}).get('authorized_fingerprint_sha256')==link['action_fingerprint_sha256'] and
                    f.get('details',{}).get('result_sha256')==link.get('result_sha256')]
                if observations:
                    output.update(authorization_check='primary_admission_observed',
                                  authorization_fact_ids=sorted({f['fact_id'] for f in observations}),
                                  identity_hash_scheme='sha256_utf8_tool_id',
                                  comparison_scheme='sha256_canonical_json_utf8',
                                  observation_classes=sorted({f['details'].get('observation_class','unknown') for f in observations}))
                    r['admission_observations'].append({'artifact_id':artifact.get('artifact_id'),
                        'tool_call_id_sha256':link['tool_call_id_sha256'],'fact_ids':output['authorization_fact_ids'],
                        'authority':'existing_primary_execution_graph','boundary':'sideband_observed_admission'})
                r['tool_links'].append(output)
        integrity=artifact.get('integrity',{})
        if integrity.get('archive_integrity')=='invalid':r['findings'].append({'artifact_id':artifact.get('artifact_id'),'code':'archive_integrity_failed'})
        if artifact.get('wire',{}).get('validation_result')=='invalid':r['findings'].append({'artifact_id':artifact.get('artifact_id'),'code':'wire_or_parameters_invalid'})
    # An observed ingress attempt need not have reached Step/Attachment creation.
    # Preserve explicit source references rather than inventing a ledger record.
    seen_edges={a.get('edge_transaction_id') for a in r['attempts']}
    origin_rows=[(f,{'fact_id':f.get('fact_id'),'source':f.get('source')}) for f in r['facts']]
    origin_rows += [(a.get('identities',{}),{'artifact_id':a.get('artifact_id')}) for a in analyzed_artifacts if a.get('integrity',{}).get('index_binding')=='verified']
    additional={}
    for ids,reference in origin_rows:
        edge=ids.get('edge_transaction_id')
        if not token(edge) or edge in seen_edges:continue
        record=additional.setdefault(edge,{'edge_transaction_id':edge,'ledger_attachment':'not_observed','source_references':[],
                                          'request_ids':set(),'run_step_ids':set(),'authority':'source_observation'})
        record['source_references'].append(reference)
        for singular,plural in (('request_id','request_ids'),('run_step_id','run_step_ids')):
            if token(ids.get(singular)):record[plural].add(ids[singular])
    for record in additional.values():
        record['request_ids']=sorted(record['request_ids']);record['run_step_ids']=sorted(record['run_step_ids'])
        r['attempts'].append(record)
    exchanges={}
    for a in analyzed_artifacts:
        if a.get('stage') not in ('primary_backend_request','primary_backend_response') or a.get('integrity',{}).get('index_binding')!='verified':continue
        group=a.get('capture_group_sha256')
        # No group means no pairing; keep this one observed artifact separately.
        key=group or ('unpaired:'+str(a.get('artifact_id')))
        exchange=exchanges.setdefault(key,{'capture_group_sha256':group,'association_basis':'explicit_capture_group' if group else 'not_observed','requests':[],'responses':[]})
        side='requests' if a['stage']=='primary_backend_request' else 'responses'
        exchange[side].append({'artifact_id':a.get('artifact_id'),'identities':a.get('identities',{}),
                              'capture_outcome':a.get('integrity',{}).get('capture_outcome','unknown'),
                              'archive_integrity':a.get('integrity',{}).get('archive_integrity','unknown')})
    r['backend_exchanges']=list(exchanges.values())
    # Exact matching is by the supplied namespace; an arbitrary UI UUID is not a request ID.
    search_rows=r['attempts']+r['steps']+[safe_row(v) for v in metadata.get('rows',{}).get('facts',[])]
    search_rows += [a.get('identities',{})|{'artifact_id':a.get('artifact_id')} for a in analyzed_artifacts if a.get('integrity',{}).get('index_binding')=='verified']
    matches=[v for v in search_rows if kind!='external_reference' and v.get(kind)==value]
    if matches:
        roots=sorted({v['run_step_id'] for v in matches if isinstance(v.get('run_step_id'),str)})
        r['association'].update(status='ambiguous' if kind=='request_id' and len(roots)>1 else 'exact',
                                matched_records=len(matches),run_step_ids=roots,basis='explicit_identifier_field')
    else:r['unknowns'].append({'reason':'identifier_unmapped','no_request_absence_inferred':True})
    # There is deliberately no whole-task success inference from Step COMPLETED.
    r['proof_levels']={
      'model_read':{'status':'observed' if any(a.get('stage')=='primary_backend_response' and a.get('integrity',{}).get('index_binding')=='verified' and a.get('integrity',{}).get('capture_outcome') in ('response_eof','read_interrupted','buffer_limit') for a in analyzed_artifacts) else 'unknown',
                    'scope':'backend_response_observation_not_success','references':'backend_exchanges'},
      'protocol_and_parameters':{'status':'per_artifact','references':'responses'},
      'publication':{'status':'observed' if r['publications'] else 'unknown','authority':'existing_primary_ledger'},
      'transport_observation':{'status':'observed' if r['replay_windows'] else 'unknown','boundary':'primary_delivery_record','references':'replay_windows'},
      'client_acknowledgement':{'status':'unknown','requires':'actual_peer_protocol_receipt'},
      'tool_result_admission':{'status':'observed' if r['admission_observations'] else 'unknown',
          'scope':'matched_links_only','references':'admission_observations','transcript_links_are_not_authorization':True},
      'task_outcome':{'status':'unknown','run_step_completion_is_not_outer_task_completion':True}}
    r['unknowns'].extend([{'reason':'client_protocol_ack_not_observed'}, {'reason':'outer_task_terminal_authority_not_observed'},
                          {'reason':'loss_before_producer_begin_not_enumerable'}])
    r['receipts']=[{'source':k,'snapshot_sha256':v.get('snapshot_sha256'),'source_identity':v.get('source_identity')} for k,v in snapshots.items()]
    r['report_content_sha256']=digest(r)
    return r
