#!/usr/bin/python3 -I
"""Combine two existing read-only CLI observations without inventing causality."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time

# Installed siblings are root-owned; isolated CLI execution excludes cwd/env.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import uuid

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location('lifecycle_evidence_source_shapes',Path(__file__).resolve().with_name('source_shapes.py'))
_shapes = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_shapes)
validate_history, validate_snapshot = _shapes.validate_history, _shapes.validate_snapshot

RELEASE_ROOT = Path(__file__).resolve().parents[2]
TRACE = str(RELEASE_ROOT/'bin/lifecycle-trace')
SNAPSHOT = str(RELEASE_ROOT/'bin/lifecycle-snapshot')
MAX_STDOUT = 512*1024
MAX_STDERR = 16*1024
MAX_REPORT = 3*1024*1024
TOTAL_SECONDS = 30
CALL_SECONDS = 8
TOKEN = re.compile(r'[A-Za-z0-9._:/-]{1,256}')
REQUEST_ID = re.compile(r'[A-Za-z0-9._:-]{1,128}')
HASH = re.compile(r'[a-f0-9]{64}')
SAFE_CHILD_ERRORS = frozenset('''query_unavailable query_budget cursor_source_changed
cursor_snapshot_rewound cursor_anchor_changed cursor_query_changed
too_many_edges_narrow_selector too_many_steps_narrow_selector
response_limit_reduce_page source_not_initialized sudo_required_for_readonly_sandbox
wall_timeout sqlite_busy sqlite_locked snapshot_unavailable sudo_required'''.split())


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True)


def check(condition, code):
    if not condition: raise ValueError(code)


def run_bounded(argv, timeout):
    """Capture both pipes incrementally; never retain unbounded child output.

    Killing our CLI process group does not stop systemd's shared query unit.
    That existing unit retains its own RuntimeMaxSec/TimeoutStopSec bounds.
    """
    started = time.monotonic()
    result = dict(outcome='spawn_failed',returncode=None,stdout=b'',stdout_bytes=0,
                  stderr_bytes=0,stdout_sha256=hashlib.sha256(b'').hexdigest(),
                  stderr_sha256=hashlib.sha256(b'').hexdigest(),hash_scope='bytes_observed')
    if timeout <= 0:
        return dict(result,outcome='time_budget_exhausted',elapsed_ms=0)
    proc = None
    selector = selectors.DefaultSelector()
    hashes = {'stdout':hashlib.sha256(),'stderr':hashlib.sha256()}
    counts = {'stdout':0,'stderr':0}
    retained = bytearray()
    outcome = 'completed'
    try:
        proc = subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'},
            cwd='/',start_new_session=True)
        for name, pipe in (('stdout',proc.stdout),('stderr',proc.stderr)):
            os.set_blocking(pipe.fileno(),False)
            selector.register(pipe,selectors.EVENT_READ,name)
        deadline = started+timeout
        while selector.get_map() or proc.poll() is None:
            remaining = deadline-time.monotonic()
            if remaining <= 0:
                outcome = 'timeout'; break
            events = selector.select(min(remaining,0.1))
            for key,_ in events:
                name = key.data
                limit = MAX_STDOUT if name == 'stdout' else MAX_STDERR
                chunk = os.read(key.fileobj.fileno(),min(65536,limit-counts[name]+1))
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                counts[name] += len(chunk)
                hashes[name].update(chunk)
                if name == 'stdout': retained.extend(chunk[:max(0,MAX_STDOUT-len(retained))])
                if counts[name] > limit:
                    outcome = name+'_limit'; break
            if outcome != 'completed': break
    except Exception:
        outcome = 'spawn_failed' if proc is None else 'capture_failed'
    finally:
        selector.close()
        if proc is not None:
            if outcome != 'completed' or proc.poll() is None:
                try: os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError: pass
            try: result['returncode'] = proc.wait(timeout=1)
            except subprocess.TimeoutExpired: outcome = 'cleanup_timeout'
            for pipe in (proc.stdout,proc.stderr):
                if pipe is not None: pipe.close()
    result.update(outcome=outcome,stdout=bytes(retained),elapsed_ms=round((time.monotonic()-started)*1000))
    for name in ('stdout','stderr'):
        result[name+'_bytes'] = counts[name]
        result[name+'_sha256'] = hashes[name].hexdigest()
    result['capture_complete'] = outcome == 'completed'
    return result


def parse_document(body):
    def object_pairs(pairs):
        out = {}
        for key,value in pairs:
            if key in out: raise ValueError('duplicate_json_key')
            out[key] = value
        return out
    def invalid_constant(_): raise ValueError('nonfinite_json')
    return json.loads(body.decode('utf-8'),object_pairs_hook=object_pairs,parse_constant=invalid_constant)


def validate_inputs(step, selector, view, page_limit, max_pages):
    check(isinstance(step,str) and TOKEN.fullmatch(step), 'invalid_run_step_id')
    check(isinstance(selector,list) and len(selector) == 2 and selector[0] in
          ('request_id','request_hash','edge_transaction_id','agent_run_id','run_step_id'), 'invalid_history_selector')
    key,value = selector
    check(isinstance(value,str) and TOKEN.fullmatch(value), 'invalid_history_selector')
    if key == 'request_id': check(REQUEST_ID.fullmatch(value), 'invalid_request_id')
    if key == 'request_hash': check(HASH.fullmatch(value), 'invalid_request_hash')
    check(view in ('timeline','execution','control','delivery'), 'invalid_view')
    check(type(page_limit) is int and 1 <= page_limit <= 200, 'invalid_page_limit')
    check(type(max_pages) is int and 1 <= max_pages <= 3, 'invalid_max_pages')


def invoke(argv, timeout, runner, wall_clock):
    begin = int(wall_clock()*1000)
    try:
        result = runner(argv,timeout)
    except Exception:
        result = dict(outcome='runner_failed',returncode=None,stdout=b'',stdout_bytes=0,stderr_bytes=0,
                      stdout_sha256=hashlib.sha256(b'').hexdigest(),stderr_sha256=hashlib.sha256(b'').hexdigest(),
                      hash_scope='bytes_observed',capture_complete=False,elapsed_ms=0)
    public = {k:result.get(k) for k in ('outcome','returncode','stdout_bytes','stderr_bytes','stdout_sha256',
                                      'stderr_sha256','hash_scope','capture_complete','elapsed_ms')}
    public.update(invocation_started_at_ms=begin,invocation_finished_at_ms=int(wall_clock()*1000))
    if result['outcome'] != 'completed':
        public['error'] = result['outcome']
        return public,None
    try:
        value = parse_document(result['stdout'])
    except Exception:
        public['error'] = 'invalid_json_output'
        return public,None
    if result['returncode'] != 0:
        candidate = value.get('error') if isinstance(value,dict) else None
        public['error'] = candidate if isinstance(candidate,str) and candidate in SAFE_CHILD_ERRORS else 'child_failed'
        return public,None
    return public,value


def page_identity(page):
    return dict(snapshot_fact_seq=page['snapshot_fact_seq'],
        source_ids={k:('component-epochs/1' if k in ('primary_lifecycle','inbound_lifecycle') else v['source_id']) for k,v in page['sources'].items() if k != 'primary_gate'},
        gate_coverage=page.get('gate_coverage'),selector=page['selector'],
        view=page['view'],matched_edges=page['matched_edges'],direct_run_steps=page['direct_run_steps'])


def relation(history, snapshot, selector, step):
    out = dict(status='not_established',basis='insufficient_observations',atomic_combined_snapshot=False,
               causal_order_proven=False,selected_step=step,unique_run_inferred_from_origin=False)
    if not history['pages'] or snapshot.get('document') is None: return out
    first = history['pages'][0]
    current = snapshot['document']
    same_source = first['sources']['primary_ledger']['source_id'] == current['source_id']
    out['primary_source_identity_match'] = same_source
    if not same_source:
        return dict(out,status='source_identity_mismatch',basis='different_authoritative_source')
    if not current['snapshot']['found']:
        return dict(out,basis='snapshot_target_not_found')
    key,value = selector
    if key == 'run_step_id':
        established, basis = value == step, 'explicit_same_step_selector'
    elif key == 'agent_run_id':
        established = current['snapshot']['agent_run']['agent_run_id'] == value
        basis = 'snapshot_parent_run_reference'
    else:
        established = step in first['direct_run_steps']
        basis = 'projected_direct_run_step_reference'
    return dict(out,status='established' if established else 'not_established',
                basis=basis if established else 'no_observed_direct_reference')


def collect(run_step_id, *, history_selector=None, view='timeline', page_limit=100,max_pages=3,
            runner=run_bounded,clock=time.monotonic,wall_clock=time.time):
    selected = history_selector or ['run_step_id',run_step_id]
    validate_inputs(run_step_id,selected,view,page_limit,max_pages)
    started = clock()
    deadline = started+TOTAL_SECONDS
    began_ms = int(wall_clock()*1000)
    history = dict(status='failed',selector={selected[0]:selected[1]},view=view,page_limit=page_limit,
                   max_pages=max_pages,pages=[],calls=[],fact_count=0,next_cursor=None,has_more=None,
                   stop_reason=None)
    seen_ids, seen_cursors = set(),set()
    fixed = None
    previous_position = None
    cursor = None
    for _ in range(max_pages):
        available = deadline-clock()-CALL_SECONDS  # reserve one bounded snapshot call
        if available <= 0:
            history['stop_reason'] = 'history_time_budget'; break
        argv = [TRACE,'--'+selected[0].replace('_','-'),selected[1], '--view',view,'--limit',str(page_limit)]
        if cursor is not None: argv += ['--cursor',cursor]
        call,value = invoke(argv,min(CALL_SECONDS,available),runner,wall_clock)
        history['calls'].append(call)
        if value is None:
            history['stop_reason'] = call['error']; break
        try:
            page = validate_history(value,selected,view,page_limit)
            identity = page_identity(page)
            check(fixed is None or fixed == identity,'pagination_identity_changed')
            ids = [fact['fact_id'] for fact in page['facts']]
            check(len(set(ids)) == len(ids) and not seen_ids.intersection(ids),'duplicate_fact')
            positions = [(f['occurred_at_ms'],f['fact_seq']) for f in page['facts']]
            check(all(a < b for a,b in zip(positions,positions[1:])) and
                  (not positions or previous_position is None or previous_position < positions[0]),'pagination_order_changed')
            next_cursor = page['next_cursor']
            check(next_cursor is None or next_cursor not in seen_cursors,'pagination_cursor_repeated')
        except Exception as exc:
            own_codes = {'pagination_identity_changed','duplicate_fact','pagination_order_changed','pagination_cursor_repeated'}
            call['error'] = str(exc) if type(exc) is ValueError and str(exc) in own_codes else 'history_document_invalid'
            history['stop_reason'] = call['error']; break
        fixed = identity
        seen_ids.update(ids)
        if positions: previous_position = positions[-1]
        if next_cursor is not None: seen_cursors.add(next_cursor)
        history['pages'].append(page)
        history.update(fact_count=history['fact_count']+len(ids),has_more=page['has_more'],next_cursor=next_cursor)
        if not page['has_more']:
            history.update(status='complete',stop_reason='end_of_fixed_fact_snapshot'); break
        cursor = next_cursor
    if history['status'] != 'complete':
        history['status'] = 'partial' if history['pages'] else 'failed'
        history['stop_reason'] = history['stop_reason'] or 'page_budget'
    snapshot = dict(status='failed',requested_run_step_id=run_step_id,call=None,document=None)
    available = deadline-clock()
    if available <= 0:
        snapshot['error'] = 'snapshot_time_budget'
    else:
        call,value = invoke([SNAPSHOT,'--run-step-id',run_step_id],min(CALL_SECONDS,available),runner,wall_clock)
        snapshot['call'] = call
        if value is None:
            snapshot['error'] = call['error']
        else:
            try:
                snapshot['document'] = validate_snapshot(value,run_step_id)
                snapshot['status'] = 'observed'
            except Exception:
                snapshot['error'] = call['error'] = 'snapshot_document_invalid'
    association = relation(history,snapshot,selected,run_step_id)
    issues = []
    if history['status'] != 'complete': issues.append('history_'+history['status'])
    if snapshot['status'] != 'observed': issues.append('snapshot_unavailable')
    elif not snapshot['document']['snapshot']['found']: issues.append('snapshot_target_not_found')
    if association['status'] != 'established': issues.append('association_'+association['status'])
    if any(p['coverage']['freshness'] == 'degraded' for p in history['pages']): issues.append('history_coverage_degraded')
    if any(p.get('gate_coverage', {}).get('complete') is False for p in history['pages']): issues.append('gate_history_incomplete')
    status = 'failed' if not history['pages'] and snapshot['document'] is None else 'partial' if issues else 'complete'
    result = dict(protocol='lifecycle-evidence/1',evidence_id=uuid.uuid4().hex,status=status,
        evidence_started_at_ms=began_ms,evidence_finished_at_ms=int(wall_clock()*1000),
        elapsed_ms=round((clock()-started)*1000),selected_run_step_id=run_step_id,history=history,snapshot=snapshot,
        association=association,issues=issues,
        limits=dict(total_read_budget_seconds=TOTAL_SECONDS,per_command_seconds=CALL_SECONDS,
                    stdout_bytes=MAX_STDOUT,stderr_bytes=MAX_STDERR,max_pages=max_pages,max_facts=page_limit*max_pages),
        claims=dict(behavior_authority=False,control_read_path=False,atomic_combined_snapshot=False,
            causal_order_proven=False,complete_lineage=False,full_phase3_accepted=False,
            mutable_control_state_history='not_collected',g4_semantic_evidence='candidate_evaluate_observations' if any('primary_gate' in p['sources'] for p in history['pages']) else 'not_collected',
            artifact_file_observation='not_observed',replay_availability='not_evaluated',
            origin_is_unique_payload_identity=False,raw_content_copied=False))
    check(len(canonical(result).encode()) <= MAX_REPORT,'evidence_report_size')
    ended = clock()
    result['elapsed_ms'] = round((ended-started)*1000)
    result['evidence_finished_at_ms'] = int(wall_clock()*1000)
    if ended-started >= TOTAL_SECONDS:
        result['issues'].append('total_time_budget_exceeded')
        if result['status'] != 'failed': result['status'] = 'partial'
    return result


def inline(value):
    # Identifiers are already token-validated; escaping remains explicit for Markdown.
    text = str(value)
    return '`'+text.replace('`','\\`').replace('|','\\|').replace('\n',' ')+'`'


def render_markdown(report):
    history,snapshot = report['history'],report['snapshot']
    status = {
        'complete': 'The bounded evidence collection is complete.',
        'partial': 'The evidence collection has gaps.',
        'failed': 'The collection yielded no valid observations.',
    }[report['status']]
    lines = ['# Lifecycle evidence report', '', status, '',
        'The event projection and the current ledger observation were read at different times. '
        'Together they cannot establish an atomic snapshot, a complete lifecycle, receipt of all data by the client, or replay availability.', '',
        '- Evidence ID: '+inline(report['evidence_id']),
        '- Explicitly selected RunStep: '+inline(report['selected_run_step_id']),
        '- History selector: '+inline(canonical(history['selector'])),
        '- Association: '+inline(report['association']['status'])+' (basis: '+inline(report['association']['basis'])+')',
        '- History read: '+inline(history['status'])+' ('+str(history['fact_count'])+' facts across '+str(len(history['pages']))+' pages)',
        '- History stop reason: '+inline(history['stop_reason']),
        '- Current ledger observation: '+inline(snapshot['status']),
        '- Gaps: '+(', '.join(inline(v) for v in report['issues']) if report['issues'] else 'No additional read gaps were observed. The stated coverage limits still apply.'), '']
    if history['pages']:
        first = history['pages'][0]
        lines += ['## Event history', '',
            '- Fixed upper bound on fact sequence: '+inline(first['snapshot_fact_seq']),
            '- Freshness of the last page: '+inline(history['pages'][-1]['coverage']['freshness']),
            '- Distinct matching edges: '+(', '.join(inline(x) for x in first['matched_edges']) or 'None observed'),
            '- RunSteps directly associated in the projection: '+(', '.join(inline(x) for x in first['direct_run_steps']) or 'None observed'),
            '- More pages available: '+inline(history['has_more']), '',
            '| Source | Identity | Mode | Cursor / observed upper bound | Reconciliation in progress |',
            '| --- | --- | --- | --- | --- |']
        for name,state in history['pages'][-1]['sources'].items():
            lines.append('| '+inline(name)+' | '+inline(state['source_id'])+' | '+inline(state['source_mode'])+' | '+str(state['cursor'])+' / '+str(state['high_watermark'])+' | '+inline(state['reconciliation_in_progress'])+' |')
        lines += ['', 'The JSON records individual facts and freshness for each page. Timestamps determine display order only. '
            'Records marked `shared_run_step_context` may belong to other attachments and do not establish a delivery outcome for this origin.', '']
    if snapshot['document'] is not None:
        value = snapshot['document']
        lines += ['## Current ledger observation', '',
            '- Observation ID: '+inline(value['observation_id']),
            '- Source ID: '+inline(value['source_id']),
            '- Read interval (Unix ms): '+inline(value['observation_started_at_ms'])+' to '+inline(value['observation_finished_at_ms']),
            '- Step found in this snapshot: '+inline(value['snapshot']['found']),
            '- Visible event upper bound / step offset: '+inline(value['visible_event_high_watermark'])+' / '+inline(value['visible_step_event_offset']),
            '- Projection digest: '+inline(value['projection_sha256']), '',
            'The event watermark does not track mutable state versions. The observation covers ledger references to artifacts. '
            'It does not read the files or assess whether they can be replayed.', '']
    lines += ['## Interpretation and handling', '',
        'A `request_id` links an origin to one or more edges. Selecting a step does not establish that the origin belongs exclusively to it. '
        'An empty result means the copied facts contained no match. The event may still have occurred.',
        'Collection leaves facts and control state untouched and keeps shared query units running. '
        'For CLI failures it records fixed error codes, byte counts, and hashes. It does not store arbitrary subprocess output.',
        'Identifiers and allowlisted metadata can contain sensitive information. These selected fields are retained in the report.', '']
    return '\n'.join(lines)


def write_bundle(directory, report):
    destination = Path(directory)
    check(not destination.exists() and not destination.is_symlink(),'output_directory_exists')
    parent = destination.parent.resolve(strict=True)
    check(parent.is_dir(),'output_parent_not_directory')
    destination = parent/destination.name
    parent_fd = os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    directory_fd = None
    try:
        # An unprivileged owner of a parent can rename a root-created child.
        # Require a private parent before creating it; all later operations
        # use directory descriptors so a pathname swap cannot redirect writes.
        parent_stat = os.fstat(parent_fd)
        check(parent_stat.st_uid == os.geteuid() and not parent_stat.st_mode & 0o022,
              'output_parent_not_private_to_executor')
        os.mkdir(destination.name,mode=0o700,dir_fd=parent_fd)
        directory_fd = os.open(destination.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=parent_fd)
        created = os.fstat(directory_fd)
        check(created.st_uid == os.geteuid(),'output_directory_owner_changed')
        os.fchmod(directory_fd,0o700)
        def verify_name():
            present = os.stat(destination.name,dir_fd=parent_fd,follow_symlinks=False)
            check((present.st_dev,present.st_ino) == (created.st_dev,created.st_ino),'output_directory_replaced')
        verify_name()
        for name,body in [('evidence.json',canonical(report)+'\n'),('report.md',render_markdown(report))]:
            fd = os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory_fd)
            with os.fdopen(fd,'w',encoding='utf-8') as f: f.write(body)
        verify_name()
    finally:
        if directory_fd is not None: os.close(directory_fd)
        os.close(parent_fd)
    return destination


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-step-id',required=True,help='Explicit current-state observation target; never inferred from origin.')
    group = p.add_mutually_exclusive_group()
    group.add_argument('--origin-request-id')
    group.add_argument('--edge-transaction-id')
    group.add_argument('--request-hash')
    group.add_argument('--agent-run-id')
    p.add_argument('--view',choices=('timeline','execution','control','delivery'),default='timeline')
    p.add_argument('--page-limit',type=int,default=100)
    p.add_argument('--max-pages',type=int,default=3)
    p.add_argument('--output-dir',help='Optional new directory only; never overwrites existing files.')
    p.add_argument('--format',choices=('json','markdown'),default='json')
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        check(os.geteuid() == 0,'sudo_required_for_existing_readonly_tools')
        selected = next(([key,getattr(args,attribute)] for key,attribute in
                         [('request_id','origin_request_id'),('edge_transaction_id','edge_transaction_id'),
                          ('request_hash','request_hash'),('agent_run_id','agent_run_id')]
                         if getattr(args,attribute) is not None),['run_step_id',args.run_step_id])
        if args.output_dir:
            path = Path(args.output_dir)
            check(not path.exists() and not path.is_symlink(),'output_directory_exists')
        report = collect(args.run_step_id,history_selector=selected,view=args.view,page_limit=args.page_limit,max_pages=args.max_pages)
        output_failed = False
        if args.output_dir:
            try:
                write_bundle(args.output_dir,report)
            except Exception:
                output_failed = True
                report['status'] = 'partial' if report['status'] != 'failed' else 'failed'
                report['issues'].append('bundle_write_failed')
        print(canonical(report) if args.format == 'json' else render_markdown(report))
        if output_failed: return 1
        return 0 if report['status'] == 'complete' else 2
    except Exception as exc:
        fixed = {'sudo_required_for_existing_readonly_tools','output_directory_exists','invalid_run_step_id',
                 'invalid_history_selector','invalid_request_id','invalid_request_hash','invalid_view',
                 'invalid_page_limit','invalid_max_pages'}
        code = str(exc) if type(exc) is ValueError and str(exc) in fixed else 'evidence_operation_failed'
        print(canonical(dict(protocol='lifecycle-evidence/1',status='failed',error=code,behavior_authority=False)))
        return 1


if __name__ == '__main__': raise SystemExit(main())
