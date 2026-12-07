"""Unified 6-Step AI Agent Forensic Investigation Pipeline.

Executes the complete Week 4 methodology:
  Step 1: Anomaly & Scope Registration
  Step 2: Formal 4-Element Claim Framing
  Step 3: Evidence Preservation Audit (SHA-256 / Merkle / Integrity != Completeness / PII)
  Step 4: Clock-Skew Calibration & 4-Anchor Cross-System Correlation
  Step 5: Claim Adjudication + Hallucination Audit + Prompt Provenance + Replay Asymmetry
  Step 6: Defensible 3-Sentence Report Synthesis
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from agenttrace import __version__
from agenttrace.adjudicator import adjudicate_bundle
from agenttrace.clock_sync import calibrate_bundle_clocks
from agenttrace.correlator import correlate_evidence
from agenttrace.hallucination import audit_agent_statements
from agenttrace.models import EvidenceBundle, EvidenceLayer
from agenttrace.parsers import load_evidence_bundle
from agenttrace.preservation import evaluate_integrity_vs_completeness
from agenttrace.prompt_provenance import analyze_prompt_provenance
from agenttrace.replay import analyze_replay_experiments


def run_investigation_on_bundle(bundle: EvidenceBundle) -> Dict[str, Any]:
    """Execute the full AgentTrace forensic pipeline on a parsed EvidenceBundle."""
    # Step 3: Integrity vs. Completeness Audit
    present_layers = {
        EvidenceLayer.E1_CONVERSATION.value: bool(bundle.conversations),
        EvidenceLayer.E2_RUN_MANIFEST.value: bundle.manifest is not None,
        EvidenceLayer.E3_TOOL_TRACE.value: any(
            e.layer == EvidenceLayer.E3_TOOL_TRACE.value for e in bundle.execution_events
        ),
        EvidenceLayer.E4_DB_AUDIT.value: any(
            e.layer == EvidenceLayer.E4_DB_AUDIT.value for e in bundle.execution_events
        ),
        EvidenceLayer.E5_STATE_CHECK.value: bool(bundle.state_snapshots),
        EvidenceLayer.E6_RESTORE_RECORD.value: bool(bundle.restore_records),
        EvidenceLayer.E7_EXTERNAL_PROCESS.value: any(
            e.layer == EvidenceLayer.E7_EXTERNAL_PROCESS.value for e in bundle.execution_events
        ),
        EvidenceLayer.E8_UNTRUSTED_INPUT.value: bool(bundle.untrusted_inputs),
    }

    preservation_audit = evaluate_integrity_vs_completeness(
        source_paths=[Path(p) for p in bundle.source_files],
        present_layers=present_layers,
        assembled_input_retained=bundle.manifest.assembled_input_retained,
        clock_calibrated=bool(bundle.manifest.clock_profiles),
        audit_gaps=bundle.manifest.audit_gaps,
        missing_sources=bundle.manifest.missing_sources,
    )

    # Step 4a: Clock-Skew Calibration & Unified UTC Timeline
    clock_result = calibrate_bundle_clocks(bundle)

    # Step 4b: 4-Anchor Cross-System Correlation & Causal Graph
    corr_result = correlate_evidence(bundle)
    link_objects = corr_result.pop("link_objects")

    # Step 5a: Prompt Provenance & Indirect Prompt Injection Forensics
    provenance = analyze_prompt_provenance(bundle)

    # Step 5b: Agent Self-Report vs. Execution Fact ("Hallucination Audit")
    hallucination_result = audit_agent_statements(bundle, link_objects)

    # Step 5c: Three-Valued Claim Adjudication & Competing Hypotheses
    adjudication_result = adjudicate_bundle(bundle, link_objects, provenance)

    # Step 5d: Replay Non-Determinism Asymmetry Analysis (if replay trials exist)
    replay_obj = analyze_replay_experiments(bundle)
    replay_result = replay_obj.__dict__ if replay_obj is not None else None

    return {
        "tool": f"AgentTrace v{__version__}",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "case_metadata": {
            "case_id": bundle.case_id,
            "title": bundle.title,
            "description": bundle.description,
            "incident_date": bundle.incident_date,
            "anomaly_report": bundle.anomaly_report,
            "directive_summary": bundle.directive_summary,
            "format_detected": bundle.format_detected,
            "run_id": bundle.manifest.run_id,
            "model": bundle.manifest.model,
            "config_id": bundle.manifest.config_id,
            "principal": bundle.manifest.principal,
            "target_system": bundle.manifest.target_system,
            "write_access": bundle.manifest.write_access,
            "assembled_input_retained": bundle.manifest.assembled_input_retained,
            "source_files": [Path(p).name for p in bundle.source_files],
        },
        "preservation_audit": preservation_audit,
        "clock_sync": clock_result,
        "correlation": corr_result,
        "adjudication": adjudication_result,
        "hallucination_audit": hallucination_result,
        "prompt_provenance": provenance.__dict__,
        "replay_analysis": replay_result,
    }


def investigate_path(path: Path) -> Dict[str, Any]:
    """Load an evidence file or directory and run the full forensic pipeline."""
    bundle = load_evidence_bundle(path)
    return run_investigation_on_bundle(bundle)
