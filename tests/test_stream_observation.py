"""What can be inferred from an interrupted SSE stream, before publication."""
import json
import sys
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path[:0] = [str(SRC / "primary"), str(SRC)]
from phase_aware_candidate_reader import PhaseObserver
from primary_controller import budget_exhaustion_diagnosis


def frame(delta):
    event = {"choices": [{"index": 0, "delta": delta}]}
    return b"data: " + json.dumps(event).encode() + b"\n\n"


def diagnose(*chunks):
    reader = PhaseObserver()
    reader.note_headers_received()
    for chunk in chunks:
        reader.feed(chunk)
    return budget_exhaustion_diagnosis(reader.snapshot().safe_dict())


class InterruptedStream(unittest.TestCase):
    def test_headers_and_partial_frame(self):
        tail = b'data: {"choices":'
        report = diagnose(tail)
        self.assertEqual(report["progress"], "awaiting_first_fragment")
        self.assertEqual(report["parsed_json_events"], 0)
        self.assertEqual(report["unframed_tail_bytes"], len(tail))

    def test_reasoning_does_not_expose_text(self):
        report = diagnose(frame({"reasoning_content": "synthetic private content"}))
        self.assertEqual(report["progress"], "private_reasoning")
        self.assertEqual(report["reasoning_delta_count"], 1)
        self.assertNotIn("synthetic private content", json.dumps(report))

    def test_argument_fragment(self):
        calls = [{"index": 0, "function": {"arguments": '{"value":'}}]
        report = diagnose(frame({"tool_calls": calls}))
        self.assertEqual(report["progress"], "tool_arguments_incomplete")
        self.assertIs(report["tool_argument_closed"], False)

    def test_bad_frame_is_distinct_from_waiting(self):
        report = diagnose(b"data: {invalid}\n\n")
        self.assertEqual(report["progress"], "unknown")
        self.assertEqual(report["framed_data_events"], 1)
        self.assertEqual(report["parsed_json_events"], 0)
