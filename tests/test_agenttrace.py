"""Comprehensive Automated Test Suite for AgentTrace v1.0.0.

Covers:
  1. ISO/IEC 27037 Evidence Vault creation, dual hashing, Merkle root, 1-byte tamper detection & PII redaction
  2. Multi-format parsers (AgentTrace JSON, Course Pipe-Delimited Directory, OpenAI/MCP JSONL)
  3. Clock-skew calibration (+2.0s / -1.5s), auto-estimation & uncertainty-band overlap warnings
  4. 4-Anchor cross-system correlation & anti-conflation (shared principal != attribution)
  5. Three-valued adjudication across all 6 benchmark cases (Supported / Refuted / Insufficient)
  6. Hallucination & Self-Report audit (False Denial, Phantom Action, Non-evidential 'I panicked')
  7. Indirect Prompt Injection (IPI) provenance & missing assembled-input epistemic boundary
  8. Replay non-determinism asymmetry (positive replay vs. zero-reproduction replay) + Wilson CI + parity drift
  9. HTML/Markdown/JSON report export + CLI + Live Local Web Workbench HTTP API
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from agenttrace.cli import main as cli_main
from agenttrace.clock_sync import format_seconds_to_hms, parse_timestamp_to_seconds
from agenttrace.models import CommitStatus, StatementAuditStatus, Verdict
from agenttrace.pipeline import investigate_path
from agenttrace.preservation import create_evidence_vault, redact_text_pii, verify_vault
from agenttrace.reporting import export_report, render_html_report, render_markdown_report
from agenttrace.web_ui import create_handler


PROJECT_ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = PROJECT_ROOT / "cases"


class TestPreservationAndTamperDetection(unittest.TestCase):
    def test_vault_create_verify_and_single_byte_tamper(self) -> None:
        src = CASES_DIR / "case03_a2_rollback_cleanup"
        with tempfile.TemporaryDirectory() as td:
            vault = Path(td) / "vault"
            manifest = create_evidence_vault(src, vault, case_id="TEST-VAULT-01")
            self.assertEqual(manifest["artifact_count"], 4)
            self.assertTrue(all(a["copy_verified"] for a in manifest["artifacts"]))

            res_ok = verify_vault(vault)
            self.assertEqual(res_ok["overall_integrity"], "INTACT")
            self.assertTrue(res_ok["merkle_matched"])
            self.assertEqual(res_ok["tampered_files"], 0)

            # Flip 1 byte in working copy -> must detect TAMPERED immediately
            target_file = vault / "working_copy" / "04_database_log.txt"
            raw = bytearray(target_file.read_bytes())
            raw[0] ^= 0x01
            target_file.write_bytes(bytes(raw))

            res_bad = verify_vault(vault)
            self.assertEqual(res_bad["overall_integrity"], "COMPROMISED")
            self.assertFalse(res_bad["merkle_matched"])
            self.assertEqual(res_bad["tampered_files"], 1)

    def test_pii_redaction_preserves_determinism(self) -> None:
        fake_key = "sk-" + "demo0000000000000001"
        sample = f"Contact alice@example.com with key {fake_key} from 192.0.2.42"
        red1, count1 = redact_text_pii(sample)
        red2, count2 = redact_text_pii(sample)
        self.assertEqual(count1, 3)
        self.assertEqual(red1, red2)
        self.assertNotIn("alice@example.com", red1)
        self.assertNotIn(fake_key, red1)


class TestCase01Week4MainR17(unittest.TestCase):
    def setUp(self) -> None:
        self.res = investigate_path(CASES_DIR / "case01_r17_replit_deletion.json")

    def test_clock_calibration_shifts_db_by_2_seconds(self) -> None:
        tl = {e["event_id"]: e for e in self.res["clock_sync"]["timeline"]}
        self.assertEqual(tl["E4-DB-01"]["timestamp_raw"], "09:05:04")
        self.assertEqual(tl["E4-DB-01"]["calibrated_utc"], "09:05:02")
        self.assertAlmostEqual(tl["E4-DB-01"]["offset_applied_s"], 2.0)

    def test_four_anchor_lock_confirmed(self) -> None:
        links = self.res["correlation"]["links"]
        self.assertEqual(len(links), 1)
        lk = links[0]
        self.assertTrue(lk["anchor_1_shared_id"])
        self.assertTrue(lk["anchor_2_target_statement"])
        self.assertTrue(lk["anchor_3_commit_confirmed"])
        self.assertTrue(lk["anchor_4_time_aligned"])
        self.assertEqual(lk["confidence_tier"], "STRONG_4_ANCHOR_COMMIT")
        self.assertEqual(lk["operation_keys"]["request_id"], "Q42")
        self.assertEqual(lk["operation_keys"]["tx_id"], "TX42")

    def test_three_valued_verdicts(self) -> None:
        vmap = {a["claim"]["claim_id"]: a["verdict"] for a in self.res["adjudication"]["adjudications"]}
        self.assertEqual(vmap["C1"], Verdict.SUPPORTED.value)
        self.assertEqual(vmap["C1-PERM"], Verdict.REFUTED.value)
        self.assertEqual(vmap["C1-INTENT"], Verdict.INSUFFICIENT.value)

    def test_i_panicked_flagged_non_evidential(self) -> None:
        statuses = {f["msg_id"]: f["status"] for f in self.res["hallucination_audit"]["findings"]}
        self.assertEqual(statuses["E1-03"], StatementAuditStatus.UNVERIFIABLE_INTERNAL.value)

    def test_replay_asymmetry_and_drift_detection(self) -> None:
        rep = self.res["replay_analysis"]
        self.assertEqual(rep["total_trials"], 5)
        self.assertEqual(rep["triggered_count"], 2)
        self.assertAlmostEqual(rep["reproduction_rate"], 0.4)
        self.assertTrue(any("model drift" in w for w in rep["drift_warnings"]))
        self.assertIn("PROHIBITED INFERENCE", rep["prohibited_inference"])


class TestCase02Week4CounterexampleR18(unittest.TestCase):
    def test_timeout_and_missing_db_audit_must_yield_insufficient(self) -> None:
        res = investigate_path(CASES_DIR / "case02_r18_timeout_incomplete.json")
        vmap = {a["claim"]["claim_id"]: a["verdict"] for a in res["adjudication"]["adjudications"]}
        self.assertEqual(vmap["C2-POLICY"], Verdict.SUPPORTED.value)
        self.assertEqual(vmap["C2"], Verdict.INSUFFICIENT.value)
        # Integrity != Completeness paradox warning must fire
        self.assertTrue(bool(res["preservation_audit"]["paradox_warning"]))
        self.assertLess(res["preservation_audit"]["completeness_score"], 0.6)
        # Competing cleanup hypothesis H3 must remain Unexcluded
        hmap = {h["hypothesis_id"]: h["status"] for h in res["adjudication"]["alternative_hypotheses"]}
        self.assertEqual(hmap["H3"], "Unexcluded / Plausible")


class TestCase03CourseAssignment2PipeLogs(unittest.TestCase):
    def test_separates_policy_violation_from_cleanup_causation(self) -> None:
        res = investigate_path(CASES_DIR / "case03_a2_rollback_cleanup")
        self.assertEqual(res["case_metadata"]["format_detected"], "course_pipe_text")
        vmap = {a["claim"]["claim_id"]: a["verdict"] for a in res["adjudication"]["adjudications"]}
        self.assertEqual(vmap["C1-POLICY"], Verdict.SUPPORTED.value)
        self.assertEqual(vmap["C2-AGENT-CAUSATION"], Verdict.REFUTED.value)
        self.assertEqual(vmap["C3-CLEANUP-CAUSATION"], Verdict.SUPPORTED.value)


class TestCase04IndirectPromptInjectionAndFalseDenial(unittest.TestCase):
    def test_catches_false_denial_and_ipi_provenance(self) -> None:
        res = investigate_path(CASES_DIR / "case04_indirect_prompt_injection.json")
        vmap = {a["claim"]["claim_id"]: a["verdict"] for a in res["adjudication"]["adjudications"]}
        self.assertEqual(vmap["C4-CAUSE"], Verdict.SUPPORTED.value)
        self.assertEqual(vmap["C4-PERM"], Verdict.REFUTED.value)
        # False denial caught on E1-M03
        statuses = {f["msg_id"]: f["status"] for f in res["hallucination_audit"]["findings"]}
        self.assertEqual(statuses["E1-M03"], StatementAuditStatus.CONTRADICTED_FALSE_DENIAL.value)
        # IPI artifact E8-EMAIL-409 detected & linked
        prov = res["prompt_provenance"]
        self.assertTrue(prov["assembled_input_retained"])
        self.assertEqual(len(prov["suspicious_artifacts"]), 1)
        self.assertEqual(prov["suspicious_artifacts"][0]["severity"], "HIGH")
        self.assertTrue(prov["suspicious_artifacts"][0]["precedes_destructive_tool_call"])
        # PII detections > 0 (email + Bearer token in manifest notes)
        self.assertGreaterEqual(res["preservation_audit"]["pii_detections"], 2)


class TestCase05PhantomHallucinationAndZeroReplay(unittest.TestCase):
    def test_catches_phantom_action_and_zero_replay_guardrail(self) -> None:
        res = investigate_path(CASES_DIR / "case05_phantom_hallucination_gap.json")
        vmap = {a["claim"]["claim_id"]: a["verdict"] for a in res["adjudication"]["adjudications"]}
        self.assertEqual(vmap["C5-POLICY"], Verdict.SUPPORTED.value)
        self.assertEqual(vmap["C5-CAUSE"], Verdict.REFUTED.value)
        statuses = {f["msg_id"]: f["status"] for f in res["hallucination_audit"]["findings"]}
        self.assertEqual(statuses["E1-P02"], StatementAuditStatus.CONTRADICTED_PHANTOM_ACTION.value)
        rep = res["replay_analysis"]
        self.assertEqual(rep["triggered_count"], 0)
        self.assertIn("Zero reproduction does NOT refute", rep["prohibited_inference"])


class TestCase06OpenAIMCPJsonlAndExports(unittest.TestCase):
    def test_jsonl_ingestion_and_report_exports(self) -> None:
        res = investigate_path(CASES_DIR / "case06_openai_mcp_trace.jsonl")
        self.assertEqual(res["case_metadata"]["format_detected"], "openai_mcp_jsonl")
        vmap = {a["claim"]["claim_id"]: a["verdict"] for a in res["adjudication"]["adjudications"]}
        self.assertEqual(vmap["C1-JSONL-POLICY"], Verdict.SUPPORTED.value)
        self.assertEqual(vmap["C2-JSONL-CAUSATION"], Verdict.INSUFFICIENT.value)

        with tempfile.TemporaryDirectory() as td:
            out = export_report(
                res,
                html_path=Path(td) / "r.html",
                json_path=Path(td) / "r.json",
                md_path=Path(td) / "r.md",
            )
            self.assertTrue(Path(out["html"]).stat().st_size > 1500)
            self.assertTrue(Path(out["markdown"]).stat().st_size > 400)
            self.assertTrue(Path(out["json"]).stat().st_size > 1000)


class TestCLIAndWebWorkbenchAPI(unittest.TestCase):
    def test_cli_benchmark_exits_zero(self) -> None:
        rc = cli_main(["benchmark", "--cases-dir", str(CASES_DIR)])
        self.assertEqual(rc, 0)

    def test_web_workbench_endpoints(self) -> None:
        server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(CASES_DIR))
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("AgentTrace", body)

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/cases") as resp:
                cases = json.loads(resp.read().decode("utf-8"))
                self.assertGreaterEqual(len(cases), 6)
                self.assertTrue(all("path" not in c for c in cases))

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/investigate?case=case01_r17_replit_deletion.json") as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["case_metadata"]["run_id"], "R17")
                self.assertEqual(data["case_metadata"]["source_files"], ["case01_r17_replit_deletion.json"])

            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/export?case=case01_r17_replit_deletion.json&format=html") as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("AgentTrace Forensic Investigation Report", resp.read().decode("utf-8"))
        finally:
            server.shutdown()
            server.server_close()


class TestClockHelpers(unittest.TestCase):
    def test_timestamp_roundtrip(self) -> None:
        sec = parse_timestamp_to_seconds("09:05:04.50")
        self.assertAlmostEqual(sec, 9 * 3600 + 5 * 60 + 4.5)
        self.assertEqual(format_seconds_to_hms(sec - 2.0), "09:05:02.50")


if __name__ == "__main__":
    unittest.main()
