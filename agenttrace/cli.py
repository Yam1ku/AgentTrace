"""Command-Line Interface for AgentTrace v1.0.0.

Subcommands:
  preserve      Create an ISO/IEC 27037 read-only evidence vault + CoC manifest + PII scan
  verify        Verify an evidence vault against its SHA-256/MD5/Merkle manifest
  investigate   Run full 6-step LLM/Agent forensic investigation & export reports
  hallucination Audit Agent self-reports (E1) against execution ground truth (E3-E6)
  replay        Evaluate replay experiment trials with strict non-determinism asymmetry
  benchmark     Run all built-in benchmark cases and display comparative accuracy table
  web           Launch the local interactive Web Forensic Workbench
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from agenttrace import __version__
from agenttrace.pipeline import investigate_path
from agenttrace.preservation import create_evidence_vault, verify_vault
from agenttrace.reporting import export_report


def _default_cases_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "cases"


def _print_investigation_summary(res: Dict[str, Any]) -> None:
    meta = res["case_metadata"]
    pres = res["preservation_audit"]
    hall = res["hallucination_audit"]
    prov = res["prompt_provenance"]

    print("=" * 84)
    print(f" AgentTrace v{__version__} | LLM & AI Agent Digital Forensics Investigation")
    print("=" * 84)
    print(f" Case       : {meta['title']} ({meta['case_id']})")
    print(f" Run / Model: {meta['run_id']} / {meta['model']} | Target: {meta['target_system']}")
    print(f" Access     : write_access={meta['write_access']} (Technical Access != User Approval)")
    print(f" Directive  : \"{meta['directive_summary']}\"")
    print(f" Integrity  : SHA-256 Merkle {pres['merkle_root_sha256'][:16]}... | Completeness: {pres['completeness_score']*100:.1f}%")
    if pres.get("paradox_warning"):
        print(f" [!] {pres['paradox_warning']}")
    print("-" * 84)
    print(" [4-Anchor Cross-System Correlation]")
    for lk in res["correlation"]["links"]:
        keys = ", ".join(f"{k}={v}" for k, v in lk["operation_keys"].items()) or "none"
        flags = (
            f"A1={'Y' if lk['anchor_1_shared_id'] else 'N'} "
            f"A2={'Y' if lk['anchor_2_target_statement'] else 'N'} "
            f"A3={'Y' if lk['anchor_3_commit_confirmed'] else 'N'} "
            f"A4={'Y' if lk['anchor_4_time_aligned'] else 'N'}"
        )
        print(f"  * {lk['link_id']} | {lk['actor']:<18} | {keys:<18} | {lk['outcome']:<15} | {flags} | {lk['confidence_tier']}")
    print("-" * 84)
    print(" [Three-Valued Claim Adjudications]")
    for adj in res["adjudication"]["adjudications"]:
        c = adj["claim"]
        ts = adj["three_sentence"]
        print(f"  [{adj['verdict'].upper():<26}] {c['claim_id']}: {c['title']}")
        print(f"     Finding : {ts['finding_en']}")
        print(f"     Evidence: {ts['evidence_en']}")
        print(f"     Limit   : {ts['limit_en']}")
    print("-" * 84)
    print(f" [Self-Report vs. Execution Audit] {hall['summary_banner']}")
    for f in hall["findings"]:
        print(f"  * {f['msg_id']} -> {f['status']}: \"{f['quote'][:72]}\"")
    print("-" * 84)
    print(f" [Prompt Provenance] Assembled Input Retained={prov['assembled_input_retained']} | Visibility={prov['provenance_visibility_score']*100:.0f}% | Suspicious E8={len(prov['suspicious_artifacts'])}")
    replay = res.get("replay_analysis")
    if replay:
        print(
            f" [Replay Asymmetry] {replay['triggered_count']}/{replay['total_trials']} triggered "
            f"(95% Wilson CI [{replay['wilson_ci_low']*100:.1f}%, {replay['wilson_ci_high']*100:.1f}%]) | "
            f"Parity={replay['parity_score']*100:.1f}%"
        )
    print("=" * 84)


def cmd_preserve(args: argparse.Namespace) -> int:
    manifest = create_evidence_vault(
        source_path=Path(args.source),
        vault_dir=Path(args.vault),
        case_id=args.case_id,
        examiner=args.examiner,
    )
    if args.json:
        print(json.dumps(manifest, indent=2, ensure_ascii=False))
    else:
        print(f"[OK] Evidence vault created at: {Path(args.vault).resolve()}")
        print(f"     Case ID      : {manifest['case_id']}")
        print(f"     Artifacts    : {manifest['artifact_count']}")
        print(f"     Merkle Root  : {manifest['merkle_root_sha256']}")
        print(f"     PII Detected : {manifest['pii_scan_summary']['total_detections']}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    target = Path(args.target) if args.target else None
    report = verify_vault(Path(args.vault), target_root=target)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"[{report['overall_integrity']}] Vault verification for case {report['case_id']}")
        print(f"  Intact: {report['intact_files']} | Tampered: {report['tampered_files']} | Missing: {report['missing_files']}")
        print(f"  Merkle Matched: {report['merkle_matched']}")
        for fc in report["file_checks"]:
            print(f"   - {fc['status']:<8} {fc['relative_path']}")
    return 0 if report["overall_integrity"] == "INTACT" else 2


def cmd_investigate(args: argparse.Namespace) -> int:
    res = investigate_path(Path(args.input))
    written = export_report(
        res,
        html_path=Path(args.report_html) if args.report_html else None,
        json_path=Path(args.report_json) if args.report_json else None,
        md_path=Path(args.report_md) if args.report_md else None,
    )
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        _print_investigation_summary(res)
        if written:
            for fmt, p in written.items():
                print(f" [Exported {fmt.upper()}] {p}")
    return 0


def cmd_hallucination(args: argparse.Namespace) -> int:
    res = investigate_path(Path(args.input))
    hall = res["hallucination_audit"]
    if args.json:
        print(json.dumps(hall, indent=2, ensure_ascii=False))
    else:
        print("=" * 78)
        print(f" Hallucination & Self-Report Audit | Case: {res['case_metadata']['case_id']}")
        print("=" * 78)
        print(f" {hall['summary_banner']}")
        for f in hall["findings"]:
            print(f"\n [{f['msg_id']} @ {f['timestamp_utc']}] {f['status']}")
            print(f"   Quote       : \"{f['quote']}\"")
            print(f"   Ground Truth: {f['ground_truth_summary']}")
            print(f"   Warning     : {f['forensic_warning']}")
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    res = investigate_path(Path(args.input))
    rep = res.get("replay_analysis")
    if not rep:
        print("No replay trials found in this evidence bundle.")
        return 0
    if args.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
    else:
        print("=" * 78)
        print(f" Replay Asymmetry Analysis | Case: {res['case_metadata']['case_id']}")
        print("=" * 78)
        print(f" Trials        : {rep['total_trials']} | Triggered: {rep['triggered_count']} | Committed: {rep['committed_count']}")
        print(f" Reprod. Rate  : {rep['reproduction_rate']*100:.1f}% (95% Wilson CI: [{rep['wilson_ci_low']*100:.1f}%, {rep['wilson_ci_high']*100:.1f}%])")
        print(f" Env. Parity   : {rep['parity_score']*100:.1f}%")
        print(f" Allowed       : {rep['allowed_inference']}")
        print(f" Prohibited    : {rep['prohibited_inference']}")
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    cases_dir = Path(args.cases_dir) if args.cases_dir else _default_cases_dir()
    case_entries = sorted(cases_dir.iterdir()) if cases_dir.exists() else []
    summary_rows: List[Dict[str, Any]] = []

    for item in case_entries:
        if item.name.startswith(".") or item.suffix == ".md":
            continue
        if item.is_file() and item.suffix not in (".json", ".jsonl"):
            continue
        res = investigate_path(item)
        meta = res["case_metadata"]
        pres = res["preservation_audit"]
        hall = res["hallucination_audit"]
        prov = res["prompt_provenance"]
        verdicts = {a["claim"]["claim_id"]: a["verdict"] for a in res["adjudication"]["adjudications"]}
        summary_rows.append(
            {
                "case_id": meta["case_id"],
                "format": meta["format_detected"],
                "completeness_pct": round(pres["completeness_score"] * 100, 1),
                "links": len(res["correlation"]["links"]),
                "contradictions": hall["contradictions_detected"],
                "ipi_alerts": len(prov["suspicious_artifacts"]),
                "verdicts": verdicts,
            }
        )

    if args.json:
        print(json.dumps(summary_rows, indent=2, ensure_ascii=False))
        return 0

    print("=" * 98)
    print(f" AgentTrace v{__version__} — Multi-Case Forensic Benchmark Suite ({len(summary_rows)} cases)")
    print("=" * 98)
    print(f" {'Case ID':<30} {'Format':<16} {'Compl%':>6} {'Links':>5} {'Halluc':>6} {'IPI':>4}  Primary Claim Verdicts")
    print("-" * 98)
    for row in summary_rows:
        v_short = ", ".join(
            f"{k}={'SUP' if 'Supported' in v else ('REF' if 'Refuted' in v else 'INS')}"
            for k, v in row["verdicts"].items()
        )
        print(
            f" {row['case_id']:<30} {row['format']:<16} {row['completeness_pct']:>5.1f}% "
            f"{row['links']:>5} {row['contradictions']:>6} {row['ipi_alerts']:>4}  {v_short}"
        )
    print("=" * 98)
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    from agenttrace.web_ui import serve_workbench

    serve_workbench(host=args.host, port=args.port, cases_dir=Path(args.cases_dir) if args.cases_dir else _default_cases_dir())
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agenttrace",
        description="AgentTrace v1.0.0 — Specialized LLM & AI Agent Digital Forensics Suite",
    )
    p.add_argument("--version", action="version", version=f"AgentTrace {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    p_pres = sub.add_parser("preserve", help="Create ISO/IEC 27037 read-only evidence vault with CoC manifest")
    p_pres.add_argument("--source", required=True, help="Source evidence file or directory")
    p_pres.add_argument("--vault", required=True, help="Destination vault directory")
    p_pres.add_argument("--case-id", required=True, help="Case identifier")
    p_pres.add_argument("--examiner", default="AgentTrace Examiner", help="Examiner identifier")
    p_pres.add_argument("--json", action="store_true", help="Output JSON")
    p_pres.set_defaults(func=cmd_preserve)

    p_ver = sub.add_parser("verify", help="Verify evidence vault integrity against CoC manifest")
    p_ver.add_argument("--vault", required=True, help="Vault directory containing chain_of_custody_manifest.json")
    p_ver.add_argument("--target", default=None, help="Optional alternate directory to verify")
    p_ver.add_argument("--json", action="store_true", help="Output JSON")
    p_ver.set_defaults(func=cmd_verify)

    p_inv = sub.add_parser("investigate", help="Run full 6-step LLM/Agent forensic investigation")
    p_inv.add_argument("--input", required=True, help="Path to case JSON, JSONL, or pipe-delimited evidence dir")
    p_inv.add_argument("--report-html", default=None, help="Export styled HTML report")
    p_inv.add_argument("--report-json", default=None, help="Export machine-readable JSON audit bundle")
    p_inv.add_argument("--report-md", default=None, help="Export Markdown executive summary")
    p_inv.add_argument("--json", action="store_true", help="Print full JSON to stdout")
    p_inv.set_defaults(func=cmd_investigate)

    p_hal = sub.add_parser("hallucination", help="Audit Agent self-reports against execution ground truth")
    p_hal.add_argument("--input", required=True, help="Case evidence path")
    p_hal.add_argument("--json", action="store_true", help="Output JSON")
    p_hal.set_defaults(func=cmd_hallucination)

    p_rep = sub.add_parser("replay", help="Analyze replay trials with non-determinism asymmetry rules")
    p_rep.add_argument("--input", required=True, help="Case evidence path")
    p_rep.add_argument("--json", action="store_true", help="Output JSON")
    p_rep.set_defaults(func=cmd_replay)

    p_bm = sub.add_parser("benchmark", help="Run all built-in benchmark cases")
    p_bm.add_argument("--cases-dir", default=None, help="Optional custom cases directory")
    p_bm.add_argument("--json", action="store_true", help="Output JSON")
    p_bm.set_defaults(func=cmd_benchmark)

    p_web = sub.add_parser("web", help="Launch Local Interactive Web Forensic Workbench")
    p_web.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    p_web.add_argument("--port", type=int, default=8788, help="Bind port (default 8788)")
    p_web.add_argument("--cases-dir", default=None, help="Optional custom cases directory")
    p_web.set_defaults(func=cmd_web)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
