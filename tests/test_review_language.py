"""Exercise semantic review when the ASCII keyword rules cannot classify text."""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path[:0] = [str(SRC), str(SRC / "primary"), str(SRC / "outbound"), str(SRC / "shared")]

from execution_graph import _current_turn_target_reread, _natural_language_repeat_review
from outbound_gate import Candidate, GateConfig, OutboundPublicationGate
from p2_review_contract import ContractError, build_projection, validate_bound_result
from p2_reviewer import OutboundSemanticReviewer, ReviewerConfig


class ReviewLanguageTests(unittest.TestCase):
    def test_failed_tool_requires_successful_review(self):
        projection = build_projection(
            request_body=json.dumps({"messages": [{"role": "user", "content": "Vérifiez le résultat."}]}).encode(),
            candidate_view={"content": "Terminé."},
            graph_signals={"verified_tool_results": [{"success": False}]},
            embedded_review={}, trace_context={},
        )
        projection["job_id"] = "test-job"
        reviewer = OutboundSemanticReviewer(ReviewerConfig("http://localhost", "review"))
        with patch.object(reviewer, "_request", return_value=(503, b"")) as exchange:
            result = reviewer.review(projection)
        self.assertEqual(exchange.call_count, 2)
        with self.assertRaisesRegex(ContractError, "mandatory semantic review did not succeed"):
            validate_bound_result(result, projection, require_semantic_success=True)

    def test_unknown_retry_intent_stays_scoped_to_semantic_review(self):
        request = {"messages": [{"role": "tool", "content": "ok"},
                                {"role": "user", "content": "Réessayez."}]}
        self.assertFalse(_current_turn_target_reread(request))
        self.assertTrue(_natural_language_repeat_review(request))

    def test_plain_chat_bypasses_and_full_review_uses_grounded_contracts(self):
        gate = OutboundPublicationGate(GateConfig(
            enabled=True, endpoint="http://localhost", model_id="review", profile_id="test",
            model_generation_id=1, structured_output_mode="json_schema", timeout_seconds=5,
            max_request_bytes=65536, max_candidate_bytes=65536, review_policy="risk_based",
            semantic_l1_enabled=True,
        ))
        text = "Voici le résultat."
        body = {"choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}
        candidate = Candidate(json.dumps(body).encode(), 200, "OK", (), "application/json", False)
        request = json.dumps({"messages": [{"role": "user", "content": "Vérifiez."}]}).encode()
        response = {"choices": [{"message": {"content": json.dumps(gate._fast_pass_typed_evidence())}}]}
        with patch.object(gate, "_bounded_critic_exchange", return_value=(200, response)) as exchange:
            chat = gate.evaluate(request_body=request, candidate=candidate, attempt=1,
                                 graph_signals={"qa_review_path": "HARD_BYPASS"})
            self.assertEqual(chat.verdict["verdict"], "ACCEPT")
            exchange.assert_not_called()
            reviewed = gate.evaluate(request_body=request, candidate=candidate, attempt=1,
                                     graph_signals={"qa_review_path": "FULL_REVIEW"})
        exchange.assert_called_once()
        packet = json.loads(exchange.call_args.args[0]["messages"][1]["content"])
        self.assertIn("contract:completion.requires_verified_evidence", packet["allowed_contract_refs"])
        self.assertIn("contract:refusal.requires_real_blocker", packet["allowed_contract_refs"])
        self.assertEqual(packet["candidate"]["content"], text)
        self.assertFalse(reviewed.semantic_degraded)
        self.assertEqual(reviewed.verdict["verdict"], "ACCEPT")
