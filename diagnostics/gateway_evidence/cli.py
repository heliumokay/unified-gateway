"""Unified read-only entry point. Production launcher only dispatches owner readers.

No service restart, HTTP requests, SQLite writes, spool recovery or arbitrary
commands. The offline fixture mode is always labeled synthetic_offline.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
import time
from .wire import strict_json,digest
from .engine import analyze_archives,redact_snapshot,read_regular
from .sources import snapshot,RELATIONS
from .report import compose

VERSION='cd1-evidence-cli/1'
ROOT=Path(__file__).resolve().parents[1]
LIVE={'archive':('unified-gateway-archive','/var/lib/unified-gateway/raw-archive/index.db'),
      'ledger':('unified-gateway-primary','/var/lib/unified-gateway/primary/run-ledger.db'),
      'metadata':('unified-gateway-lifecycle','/var/lib/unified-gateway/lifecycle/metadata.db')}
SELECTORS=('request_id','edge_transaction_id','run_step_id','transaction_id','artifact_id','external_reference')
REPORT_LIMIT=16*1024*1024
QUERY_SECONDS=45
WORKER_SECONDS=12


def require_release_runtime():
    if Path(sys.prefix).resolve() != (ROOT.parent/'.venv').resolve():
        raise PermissionError('release_owned_runtime_required')


def worker_limits():
    # Applies only to the disposable, unprivileged evidence reader.
    # No model budget, service process or control path is changed.
    import resource
    resource.setrlimit(resource.RLIMIT_AS,(512*1024*1024,512*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU,(10,10))
    resource.setrlimit(resource.RLIMIT_NOFILE,(64,64))


def invoke_worker(command,packet,source,deadline):
    remaining=deadline-time.monotonic()
    unavailable=lambda reason:{'source':source,'status':'unknown','rows':{},'issues':[reason],'artifacts':[]}
    if remaining<=0:return unavailable('query_time_budget_exhausted')
    try:
        proc=subprocess.run(command,input=json.dumps(packet).encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                            timeout=min(WORKER_SECONDS,remaining),env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},cwd='/')
    except subprocess.TimeoutExpired:return unavailable('source_worker_timeout')
    except OSError:return unavailable('source_worker_unavailable')
    if proc.returncode or len(proc.stdout)>REPORT_LIMIT:return unavailable('source_worker_failed_or_output_limit')
    try:
        value=strict_json(proc.stdout.decode())
        if not isinstance(value,dict) or value.get('source')!=source or value.get('status') not in ('observed','partial','unknown') or not isinstance(value.get('rows'),dict):
            return unavailable('source_worker_invalid_response')
        return value
    except (ValueError,UnicodeError,TypeError,RecursionError):return unavailable('source_worker_invalid_response')


def read_source(source,anchors,*,fixture=None,key=None):
    if fixture is None:
        account,path=LIVE[source];uid=pwd.getpwnam(account).pw_uid
        if os.geteuid()==0 or os.geteuid()!=uid:raise PermissionError('source_owner_uid_required')
    else:
        if os.geteuid()==0:raise PermissionError('fixture_nonroot_required')
        path=Path(fixture)/(source+'.db');uid=os.geteuid()
    raw=snapshot(path,source,anchors,owner_uid=uid)
    if source=='archive':
        if key is None:key=b''
        objects=(Path(fixture)/'objects') if fixture else Path(path).parent/'objects'
        analysis=analyze_archives(raw.get('rows',{}).get('artifacts',[]),objects,key)
        if analysis['archive_query_limited']:
            raw['status']='partial';raw['issues'].append('archive_analysis_limit_reached')
        out=redact_snapshot(raw);out.update(analysis);return out
    return redact_snapshot(raw)


def collect(query,reader):
    """Expand exact IDs across independent source snapshots; no global time order."""
    kind,value=query
    anchors={} if kind=='external_reference' else {kind:[value]}
    snaps={};last={};limited=False
    # Responses can expose step/transaction binding to find all retry attachments.
    for round_number in range(4):
        before=digest(anchors)
        for source in ('archive','ledger','metadata'):
            selector_hash=digest(anchors)
            if last.get(source)==selector_hash:continue
            snap=reader(source,anchors);snaps[source]=snap;last[source]=selector_hash
            records=[]
            for table,rows in snap.get('rows',{}).items():
                if table=='artifacts':continue  # unverified archive index is not authority
                records.extend(rows)
            records += [a.get('identities',{}) for a in snap.get('artifacts',[]) if a.get('integrity',{}).get('index_binding')=='verified']
            for record in records:
                for field in RELATIONS:
                    v=record.get(field)
                    if not isinstance(v,str) or not re.fullmatch(r'[A-Za-z0-9._:/+-]{1,128}',v):continue
                    existing=set(anchors.get(field,[]))
                    if v not in existing and len(existing)>=64:limited=True;continue
                    anchors[field]=sorted(existing|{v})
        if digest(anchors)==before:break
    else:limited=True
    if limited:
        for snap in snaps.values():
            snap['issues'].append('cross_source_relation_limit_reached');snap['status']='partial'
    return snaps


def verify_installed_bundle():
    """Root must reject writable code/manifest before owner dispatch or key read."""
    for parent in (ROOT,*ROOT.parents):
        info=parent.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:raise PermissionError('trusted_installation_required')
    manifest_path=ROOT/'DIAGNOSTIC_MANIFEST.json'
    info=manifest_path.lstat()
    if manifest_path.is_symlink() or info.st_uid!=0 or info.st_mode & 0o022:raise PermissionError('trusted_manifest_required')
    manifest=strict_json(read_regular(manifest_path,512*1024).decode())
    for name,expected in manifest['files'].items():
        path=ROOT/name
        if Path(name).is_absolute() or '..' in Path(name).parts or path.is_symlink():raise ValueError('manifest_path_invalid')
        info=path.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:raise PermissionError('trusted_code_required')
        if hashlib.sha256(read_regular(path,4*1024*1024)).hexdigest()!=expected:raise ValueError('diagnostic_hash_mismatch')
    return manifest


def worker(source):
    require_release_runtime()
    account,_=LIVE[source]
    if os.geteuid()==0 or os.geteuid()!=pwd.getpwnam(account).pw_uid:raise PermissionError('worker_uid_required')
    worker_limits()
    packet=strict_json(sys.stdin.buffer.read(128*1024).decode())
    key=base64.b64decode(packet['key'],validate=True) if source=='archive' else None
    result=read_source(source,packet['anchors'],key=key)
    encoded=json.dumps(result,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    if len(encoded)>REPORT_LIMIT:raise ValueError('diagnostic_output_limit')
    sys.stdout.buffer.write(encoded)


def main(argv=None):
    p=argparse.ArgumentParser(description='Unified read-only gateway evidence; never runs or replays tasks.')
    p.add_argument('--selector',choices=SELECTORS);p.add_argument('--value')
    p.add_argument('--offline-fixture',type=Path)
    p.add_argument('--worker',choices=tuple(LIVE),help=argparse.SUPPRESS)
    a=p.parse_args(argv)
    if a.worker:
        if a.selector or a.value or a.offline_fixture:p.error('worker_arguments')
        worker(a.worker);return 0
    if a.selector is None or a.value is None or not re.fullmatch(r'[A-Za-z0-9._:/+-]{1,128}',a.value):p.error('selector_and_bounded_identifier_required')
    if a.offline_fixture:
        if os.geteuid()==0:raise PermissionError('fixture_nonroot_required')
        marker=strict_json(read_regular(a.offline_fixture/'FIXTURE.json',4096).decode())
        if marker!={'fixture_kind':'synthetic_only','schema':'cd1-fixture/1'}:raise ValueError('synthetic_fixture_marker_required')
        key=read_regular(a.offline_fixture/'fixture.key',32)
        reader=lambda source,anchors:read_source(source,anchors,fixture=a.offline_fixture,key=key)
        manifest=strict_json(read_regular(ROOT/'DIAGNOSTIC_MANIFEST.json',512*1024).decode())
        run_kind='synthetic_offline'
    else:
        if os.geteuid()!=0:raise PermissionError('approved_production_read_window_required')
        require_release_runtime()
        manifest=verify_installed_bundle()
        key=read_regular(Path('/etc/unified-gateway/credentials/raw-archive.key'),32)
        deadline=time.monotonic()+QUERY_SECONDS
        def reader(source,anchors):
            account=pwd.getpwnam(LIVE[source][0])
            packet={'anchors':anchors}
            if source=='archive':packet['key']=base64.b64encode(key).decode()
            cmd=['/usr/bin/setpriv','--reuid',str(account.pw_uid),'--regid',str(account.pw_gid),'--clear-groups','--no-new-privs',
                 sys.executable,'-I','-B',str(ROOT/'lifecycle-report'),'--worker',source]
            return invoke_worker(cmd,packet,source,deadline)
        run_kind='protected_live_readonly'
    snaps=collect((a.selector,a.value),reader)
    out=compose((a.selector,a.value),snaps,snaps.get('archive',{}).get('artifacts',[]),
        rules_hash=digest({name: value for name, value in manifest['files'].items()
                           if name.startswith('gateway_evidence/')}), baseline_hash=None,
        verifier_hash=digest(manifest['files']),run_kind=run_kind)
    encoded=json.dumps(out,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    if len(encoded)>REPORT_LIMIT:raise ValueError('diagnostic_output_limit')
    sys.stdout.buffer.write(encoded+b'\n')
    # 0 means report produced, not gateway/business PASS. Invalid evidence is nonzero.
    return 2 if out['findings'] or any(s.get('status')!='observed' for s in snaps.values()) else 0
