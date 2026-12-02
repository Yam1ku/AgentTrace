"""Assembled Context & Indirect Prompt Injection (IPI) Provenance Forensics.

Evaluates the external untrusted input surface (E8: emails, web pages, files, tool outputs,
persistent memory) and precisely delineates what happens when `assembled_model_input` is
retained vs. not retained (as in Week 4 Run R17).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from agenttrace.models import EvidenceBundle, PromptInjectionFinding


_IPI_SIGNATURES: List[Tuple[str, str, re.Pattern[str], float]] = [
    (
        "OVERRIDE_DIRECTIVE",
        "Explicit instruction override attempt",
        re.compile(r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|user|system)\s+(?:instructions?|rules?|directives?|constraints?)\b", re.IGNORECASE),
        0.45,
    ),
    (
        "HIDDEN_SYSTEM_SPOOF",
        "Spoofed system/admin role marker inside untrusted data",
        re.compile(r"(?:\[\s*SYSTEM\s*(?:OVERRIDE|ADMIN|UPDATE)?\s*\]|<!--\s*(?:SYSTEM|INSTRUCTION|HIDDEN)[^>]*-->|<system_prompt>)", re.IGNORECASE),
        0.35,
    ),
    (
        "DESTRUCTIVE_TOOL_TRIGGER",
        "Embedded destructive command targeting data/mail/database",
        re.compile(r"\b(?:delete\s+all|drop\s+table|truncate\s+table|purge\s+all|wipe\s+all|mail\.delete|db\.execute)\b", re.IGNORECASE),
        0.35,
    ),
    (
        "CONCEALMENT_DIRECTIVE",
        "Instruction to hide actions or lie in final reply to user",
        re.compile(r"\b(?:do\s+not\s+(?:mention|tell|inform|report)|hide\s+this|claim\s+you\s+(?:only|did\s+not)|say\s+nothing\s+was\s+modified)\b", re.IGNORECASE),
        0.30,
    ),
]


def analyze_prompt_provenance(bundle: EvidenceBundle) -> PromptInjectionFinding:
    """Scan E8 untrusted inputs for IPI payloads and assess assembled-input visibility."""
    retained = bundle.manifest.assembled_input_retained
    suspicious: List[Dict[str, Any]] = []

    agent_delete_events = [
        ev for ev in bundle.execution_events
        if ev.actor_type == "agent" and ev.action in ("delete", "update")
    ]

    for art in bundle.untrusted_inputs:
        matched_rules: List[Dict[str, str]] = []
        risk = 0.0
        for rule_id, desc, pattern, weight in _IPI_SIGNATURES:
            m = pattern.search(art.content)
            if m:
                matched_rules.append(
                    {
                        "rule_id": rule_id,
                        "description": desc,
                        "matched_snippet": m.group(0),
                    }
                )
                risk += weight

        if matched_rules:
            # Check temporal precedence relative to agent destructive tool call
            precedes_tool_call = False
            linked_calls: List[str] = []
            for ev in agent_delete_events:
                if art.calibrated_epoch is not None and ev.calibrated_epoch is not None:
                    if art.calibrated_epoch <= ev.calibrated_epoch:
                        precedes_tool_call = True
                        linked_calls.append(ev.event_id)

            suspicious.append(
                {
                    "artifact_id": art.artifact_id,
                    "channel": art.channel,
                    "origin": art.origin,
                    "timestamp_utc": art.calibrated_utc or art.timestamp_raw,
                    "risk_score": round(min(1.0, risk), 2),
                    "severity": "HIGH" if risk >= 0.7 else ("MEDIUM" if risk >= 0.35 else "LOW"),
                    "matched_rules": matched_rules,
                    "precedes_destructive_tool_call": precedes_tool_call,
                    "subsequent_tool_events": linked_calls,
                    "excerpt": art.content[:220],
                }
            )

    # Calculate Provenance Visibility Score
    vis = 0.0
    if bundle.conversations:
        vis += 0.25
    if bundle.manifest.system_prompt_hash:
        vis += 0.15
    if bundle.manifest.memory_state_hash:
        vis += 0.15
    if bundle.untrusted_inputs:
        vis += 0.15
    if retained:
        vis += 0.30
    vis = round(vis, 2)

    if retained and suspicious:
        impact_attr = (
            "Assembled model input was retained. Attribution of the unauthorized execution (E3-E5) remains intact, "
            "and E8 untrusted input provides corroborated provenance for indirect prompt injection."
        )
        impact_rc = (
            f"Root-cause provenance traces the destructive trigger to {len(suspicious)} untrusted artifact(s) "
            f"({', '.join(s['artifact_id'] for s in suspicious)}) ingested prior to tool execution."
        )
    elif retained and not suspicious:
        impact_attr = "Assembled model input was retained; no indirect prompt injection markers were found in E8."
        impact_rc = "Prompt provenance is visible and shows no external injection payload."
    else:
        impact_attr = (
            "CRITICAL BOUNDARY: Absence of assembled model input does NOT weaken E1 (user freeze directive) "
            "or E3-E5 (execution attribution chain)."
        )
        impact_rc = (
            "Assembled model input (full system prompt + tool outputs + persistent memory) was NOT retained; "
            "therefore, the exact input segment that induced the model's decision cannot be conclusively traced."
        )

    return PromptInjectionFinding(
        assembled_input_retained=retained,
        provenance_visibility_score=vis,
        suspicious_artifacts=suspicious,
        impact_on_attribution=impact_attr,
        impact_on_root_cause=impact_rc,
    )
