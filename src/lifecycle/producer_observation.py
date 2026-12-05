"""Bounded diagnostic observation; never gates fact reads or Task Control."""
import json
import os
from pathlib import Path
import re
import stat
import time

COUNTERS = frozenset('''pid started_at_ms generated_at_ms queue_depth intake_facts_written_total
intake_facts_duplicates_total intake_facts_dropped_total intake_facts_write_error_total
intake_facts_enqueue_error_total status_write_error_total'''.split())
FIELDS = COUNTERS | {'schema', 'producer_instance_id', 'producer_state', 'enabled', 'worker_alive', 'last_successful_commit_at_ms'}


def validate(report):
    if not isinstance(report, dict) or set(report) != FIELDS:
        return False
    if report['schema'] != 'intake-producer-status/1' or not isinstance(report['producer_state'], str) or report['producer_state'] not in {'running', 'stopped'}:
        return False
    if not isinstance(report['producer_instance_id'], str) or not re.fullmatch('[a-f0-9]{32}', report['producer_instance_id']):
        return False
    if not all(type(report[k]) is int and 0 <= report[k] < 2**63 for k in COUNTERS):
        return False
    if not all(type(report[k]) is bool for k in ('enabled', 'worker_alive')):
        return False
    committed = report['last_successful_commit_at_ms']
    return committed is None or (type(committed) is int and 0 <= committed < 2**63)


def sanitize(value):
    invalid = {'status': 'invalid', 'observed_at_ms': int(time.time()*1000)}
    if not isinstance(value, dict) or set(value) - {'status', 'observed_at_ms', 'report'}:
        return invalid
    if type(value.get('observed_at_ms')) is not int or not 0 <= value['observed_at_ms'] < 2**63:
        return invalid
    if value.get('status') == 'observed' and validate(value.get('report')):
        return {'status': 'observed', 'observed_at_ms': value['observed_at_ms'], 'report': value['report']}
    if isinstance(value.get('status'), str) and value['status'] in {'missing', 'invalid', 'unavailable'} and 'report' not in value:
        return {'status': value['status'], 'observed_at_ms': value['observed_at_ms']}
    return invalid


def observe(db_path, status_path):
    result = {'status': 'unavailable', 'observed_at_ms': int(time.time()*1000)}
    fd = None
    try:
        db = Path(db_path)
        path = Path(status_path)
        if path != Path(str(db)+'.status.json'):
            return dict(result, status='invalid')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid != db.stat().st_uid or s.st_size > 8192:
            return dict(result, status='invalid')
        raw = os.read(fd, 8193)
        if len(raw) > 8192:
            return dict(result, status='invalid')
        report = json.loads(raw)
        if not validate(report):
            return dict(result, status='invalid')
        return dict(result, status='observed', report=report)
    except FileNotFoundError:
        return dict(result, status='missing')
    except (ValueError, UnicodeError, TypeError):
        return dict(result, status='invalid')
    except Exception:
        return result
    finally:
        if fd is not None:
            os.close(fd)
