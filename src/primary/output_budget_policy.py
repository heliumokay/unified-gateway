"""Context-bound output allowance; timing is observation, not a token cap.

Bootstrap 13.5 tps is an inherited observation fallback, not a token limit.
Calibration uses >=3 substantial receipts, a lower empirical decile and 10%
margin. These are initial policy parameters, not statistical guarantees.
No disk, journal, Metadata or archive access is allowed in this module.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from collections import OrderedDict, deque
import hashlib
import math
import threading
import time

POLICY = 'o7-context-output-budget/2'
BOOTSTRAP_TPS = 13.5
MIN_SAMPLES = 3
MIN_SAMPLE_TOKENS = 128
SAMPLE_TTL_SECONDS = 1800.0
RATE_MARGIN = 0.9
MAX_COHORTS = 128
MAX_SAMPLES = 64


class OutputBudgetError(ValueError):
    def __init__(self, code, telemetry=None):
        super().__init__(code)
        self.code = code
        self.telemetry = telemetry or {}


def positive_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def explicit_cap(request):
    caps = []
    for key in ('max_tokens', 'max_completion_tokens'):
        if key not in request or request[key] is None:
            continue
        if not positive_int(request[key]):
            raise OutputBudgetError('primary_output_budget_invalid_client_cap')
        caps.append(request[key])
    return min(caps) if caps else None


@dataclass
class Ticket:
    identity: str
    bucket: int
    mode: str
    peak_load: int
    timing: dict | None = None
    started: bool = False


class OutputBudgetPolicy:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.RLock()
        self.samples = OrderedDict()
        self.active = {}
        self.failures = 0
        self.rejected_samples = 0

    @staticmethod
    def cohort(identity, prompt_tokens, mode):
        return (hashlib.sha256(str(identity).encode()).hexdigest(),
                -1 if prompt_tokens is None else int(prompt_tokens) // 32768, str(mode))

    @contextmanager
    def dispatch(self, *, identity, prompt_tokens, mode):
        ident, bucket, phase = self.cohort(identity, prompt_tokens, mode)
        with self.lock:
            peers = [t for t in self.active.values() if t.identity == ident]
            ticket = Ticket(ident, bucket, phase, len(peers) + 1)
            for peer in peers:
                peer.peak_load = max(peer.peak_load, ticket.peak_load)
            self.active[id(ticket)] = ticket
        try:
            yield ticket
        finally:
            with self.lock:
                self.active.pop(id(ticket), None)
                if ticket.started:
                    self._finish(ticket)

    def _finish(self, ticket):
        key = (ticket.identity, ticket.bucket, ticket.mode, ticket.peak_load)
        timing = ticket.timing or {}
        n, ms = timing.get('predicted_n'), timing.get('predicted_ms')
        reported = timing.get('predicted_per_second')
        values = (n, ms, reported)
        valid = all(isinstance(v, (int, float)) and not isinstance(v, bool)
                    and math.isfinite(v) and v > 0 for v in values)
        if not valid:
            self.failures += 1
            # Missing/aborted timings cannot silently preserve an optimistic
            # cohort. Invalidate all load buckets for this identity/phase/depth.
            for existing in list(self.samples):
                if existing[:3] == key[:3]:
                    slow = [r for stamp, r in self.samples[existing]
                            if self.clock()-stamp <= SAMPLE_TTL_SECONDS and r*RATE_MARGIN < BOOTSTRAP_TPS]
                    if slow:
                        self.samples[existing] = deque([(self.clock(), min(slow))], maxlen=MAX_SAMPLES)
                    else:
                        del self.samples[existing]
            return
        rate = 1000.0 * n / ms
        if not math.isfinite(rate) or abs(rate - reported) > max(0.05, rate * 0.02):
            self.rejected_samples += 1
            return
        if n < MIN_SAMPLE_TOKENS:
            self.rejected_samples += 1
            return
        rows = self.samples.setdefault(key, deque(maxlen=MAX_SAMPLES))
        rows.append((self.clock(), rate))
        self.samples.move_to_end(key)
        while len(self.samples) > MAX_COHORTS:
            self.samples.popitem(last=False)

    def rate(self, *, identity, prompt_tokens, mode, ticket=None):
        prefix = self.cohort(identity, prompt_tokens, mode)
        with self.lock:
            load = ticket.peak_load if ticket is not None else max(
                1, 1 + sum(t.identity == prefix[0] for t in self.active.values()))
            rows = self.samples.get((*prefix, load), ())
            rates = sorted(rate for stamp, rate in rows if self.clock() - stamp <= SAMPLE_TTL_SECONDS)
        if len(rates) < MIN_SAMPLES:
            # A slow valid sample already lowers bootstrap; fast samples need
            # enough peers before they may increase a future budget.
            value = min([BOOTSTRAP_TPS] + [r * RATE_MARGIN for r in rates])
            source = 'bootstrap-policy' if not rates else 'bootstrap-with-slow-sample-bound'
        else:
            value = rates[max(0, math.ceil(len(rates) * .1) - 1)] * RATE_MARGIN
            source = 'runtime-measured-lower-decile'
        return value, {'rate_source': source, 'decode_tps': value,
                       'rate_samples': len(rates), 'gateway_peak_load': load,
                       'prompt_bucket': prefix[1], 'runtime_identity_sha256': prefix[0]}

    def decide(self, request, *, mode, context_tokens, prompt_tokens,
               soft_seconds, guard_seconds, prefill_seconds=0.0,
               identity='', ticket=None, model_output_cap=None):
        client = explicit_cap(request)
        if not positive_int(context_tokens):
            raise OutputBudgetError('primary_output_budget_context_unknown')
        if prompt_tokens is not None and (
            not isinstance(prompt_tokens, int) or isinstance(prompt_tokens, bool) or prompt_tokens < 0):
            raise OutputBudgetError('primary_output_budget_invalid_prompt_count')
        if any(not isinstance(v, (int, float)) or isinstance(v, bool) or not math.isfinite(v)
               for v in (soft_seconds, guard_seconds, prefill_seconds)):
            raise OutputBudgetError('primary_output_budget_invalid_time')
        rate, receipt = self.rate(identity=identity, prompt_tokens=prompt_tokens, mode=mode, ticket=ticket)
        seconds = soft_seconds - max(0.0, guard_seconds) - max(0.0, prefill_seconds)
        # Unknown rendered tokens preserves the existing external-model context
        # authority fallback; it is explicitly not a local fit proof.
        headroom = context_tokens - (prompt_tokens or 0)
        product = seconds * rate
        time_cap = 0 if seconds <= 0 else (context_tokens if product == math.inf else math.floor(product))
        # Allowance is not a promise to consume every token before the deadline.
        # Actual time is enforced by the existing admission clock/watchdog;
        # neither measured speed nor an unmeasured fallback clips token allowance.
        limits = {'context': headroom}
        if client is not None:
            limits['client'] = client
        if model_output_cap is not None:
            if not positive_int(model_output_cap):
                raise OutputBudgetError('primary_output_budget_invalid_model_cap')
            limits['model'] = model_output_cap
        effective = min(limits.values())
        floor = min(client, 4096 if mode == 'ACT' else 2048) if client is not None else (4096 if mode == 'ACT' else 2048)
        info = {'policy': POLICY, 'mode': mode, 'requested_max_tokens': client,
                'effective_max_tokens': effective, 'context_capacity_tokens': context_tokens,
                'prompt_tokens_with_pad': prompt_tokens, 'context_headroom_tokens': headroom,
                'context_proof': 'rendered-with-pad' if prompt_tokens is not None else 'external-model-authority',
                'soft_budget_seconds': soft_seconds, 'guard_seconds': guard_seconds,
                'prefill_reserve_seconds': prefill_seconds, 'decode_seconds': seconds,
                'minimum_useful_output_tokens': floor, 'limits': limits,
                'token_limit_authority': 'context-client-model',
                'throughput_limits_tokens': False,
                'estimated_time_capacity_tokens_observation': time_cap,
                'time_feasibility_proven': False,
                'limiting_factors': [k for k, value in limits.items() if value == effective], **receipt}
        if seconds <= 0:
            raise OutputBudgetError('primary_output_budget_time_exhausted', info)
        if effective < floor:
            raise OutputBudgetError('primary_output_budget_insufficient', info)
        shaped = dict(request)
        shaped.pop('max_completion_tokens', None)
        shaped['max_tokens'] = effective
        return shaped, info

    def status(self):
        with self.lock:
            return {'policy': POLICY, 'bootstrap_tps_policy': BOOTSTRAP_TPS,
                    'minimum_samples_policy': MIN_SAMPLES, 'rate_margin_policy': RATE_MARGIN,
                    'sample_ttl_seconds': SAMPLE_TTL_SECONDS, 'cohorts': len(self.samples),
                    'failures': self.failures, 'rejected_samples': self.rejected_samples,
                    'active_dispatches': len(self.active), 'metadata_dependency': False,
                    'token_limit_authority': 'context-client-model',
                    'throughput_limits_tokens': False}
