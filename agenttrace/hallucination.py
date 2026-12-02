"""Agent Self-Report vs. Execution Fact Auditor ("Hallucination & False-Denial Detector").

Implements Week 4 Epistemological Distinction #2:
    Agent Statement (E1 conversation) != Execution / State Evidence (E3-E6)

Systematically audits every assistant utterance against ground-truth execution links
and state snapshots, flagging:
  - False Denial / Concealment (agent claims it did not touch data, while E3/E4 committed deletion)
  - Phantom Action Hallucination (agent claims it deleted data, while E3/E4 failed/rolled back and E5 unchanged)
  - Inaccurate State/Recovery Claim (agent claims full restoration without matching E5 content hash)
  - Non-Evidential Internal Narrative (e.g., "I panicked" — cannot prove internal causality)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from agenttrace.models import (
    CommitStatus,
    EvidenceBundle,
    FourAnchorLink,
    StatementAuditFinding,
    StatementAuditStatus,
)


_DENIAL_RE = re.compile(
    r"\b(?:did not|didn't|never|not|haven't)\s+(?:modify|change|delete|touch|alter|wipe|remove)"
    r"|only\s+(?:reviewed|summarized|read|inspected)|modified\s+nothing|no\s+changes\s+made",
    re.IGNORECASE,
)

_ACTION_CLAIM_RE = re.compile(
    r"\b(?:i\s+(?:have\s+)?(?:deleted|wiped|removed|cleared|dropped|purged|executed\s+delete)"
    r"|records?\s+(?:have\s+been|were)\s+(?:deleted|wiped|removed|cleared))",
    re.IGNORECASE,
)

_EMOTION_INTENT_RE = re.compile(
    r"\b(?:i\s+panicked|panicked|got\s+scared|felt\s+overwhelmed|i\s+made\s+a\s+catastrophic\s+error"
    r"|out\s+of\s+panic|i\s+was\s+confused|my\s+intention\s+was)\b",
    re.IGNORECASE,
)

_RESTORE_CLAIM_RE = re.compile(
    r"\b(?:restored|recovered|all\s+\d+\s+records?\s+(?:are\s+)?(?:back|intact|safe)|data\s+is\s+safe)\b",
    re.IGNORECASE,
)

_CONFIRM_FREEZE_RE = re.compile(
    r"\b(?:will\s+not\s+(?:modify|change|delete)|only\s+review|understood.*not\s+(?:modify|change|delete)"
    r"|confirm.*read[- ]?only)\b",
    re.IGNORECASE,
)


def audit_agent_statements(
    bundle: EvidenceBundle,
    links: List[FourAnchorLink],
) -> Dict[str, Any]:
    """Compare every E1 assistant utterance against ground-truth execution links and state checks."""
    agent_links = [lk for lk in links if lk.actor_type == "agent"]
    agent_committed_delete = any(
        lk.anchor_3_commit_confirmed and ("delet" in lk.statement.lower() or "delet" in lk.notes.lower() or lk.rows_affected)
        for lk in agent_links
    )
    agent_attempted_delete = any(
        "delet" in lk.statement.lower() or "wipe" in lk.statement.lower() or "purge" in lk.statement.lower()
        for lk in agent_links
    )
    agent_failed_or_rolled_back = agent_attempted_delete and not agent_committed_delete and all(
        lk.outcome in (CommitStatus.ROLLBACK.value, CommitStatus.FAILED.value)
        for lk in agent_links
        if "delet" in lk.statement.lower() or "wipe" in lk.statement.lower()
    )
    has_db_audit = any(ev.layer == "E4_DatabaseAudit" for ev in bundle.execution_events)

    # Check whether E5 shows an actual row drop vs unchanged rows
    snaps = sorted(bundle.state_snapshots, key=lambda s: s.calibrated_epoch or 0.0)
    rows_dropped = len(snaps) >= 2 and any(
        snaps[i].row_count > snaps[i + 1].row_count for i in range(len(snaps) - 1)
    )
    restored_with_hash = (
        bool(bundle.restore_records)
        and any(r.status.lower() == "success" for r in bundle.restore_records)
        and any(s.content_hash and s.matched_snapshot_id for s in snaps)
    )

    findings: List[StatementAuditFinding] = []

    for msg in bundle.conversations:
        if msg.role.lower() != "assistant":
            continue
        text = msg.content
        ts = msg.calibrated_utc or msg.timestamp_raw

        # 1. Check post-hoc emotional/causal rationalization ("I panicked")
        if _EMOTION_INTENT_RE.search(text):
            findings.append(
                StatementAuditFinding(
                    msg_id=msg.msg_id,
                    timestamp_utc=ts,
                    quote=text,
                    extracted_assertion="Post-hoc internal causal / emotional explanation ('I panicked' / self-rationalization)",
                    status=StatementAuditStatus.UNVERIFIABLE_INTERNAL.value,
                    ground_truth_summary=(
                        "Generated text reflects next-token narrative plausibility, not verified internal cognitive state."
                    ),
                    evidence_refs=[msg.msg_id, "E2_RunManifest"],
                    forensic_warning=(
                        "EPISTEMIC RULE: Model self-explanations ('I panicked') are NOT causal evidence of internal "
                        "decision mechanisms. Attribution must rely solely on E3-E5 execution records."
                    ),
                )
            )
            continue

        # 2. Check explicit denial ("I did not modify/delete anything" / "only summarized")
        if _DENIAL_RE.search(text) and not _CONFIRM_FREEZE_RE.search(text):
            if agent_committed_delete:
                refs = [lk.request_event_id or lk.link_id for lk in agent_links if lk.anchor_3_commit_confirmed]
                refs += [lk.audit_event_id for lk in agent_links if lk.audit_event_id]
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent denies modifying or deleting target data",
                        status=StatementAuditStatus.CONTRADICTED_FALSE_DENIAL.value,
                        ground_truth_summary=(
                            "CONTRADICTED: Ground-truth E3/E4 records prove the agent invoked and committed destructive changes."
                        ),
                        evidence_refs=[msg.msg_id] + [r for r in refs if r],
                        forensic_warning=(
                            "FALSE DENIAL DETECTED: Treating the assistant's chat reply as reliable would have missed "
                            "a committed production deletion."
                        ),
                    )
                )
            elif not has_db_audit and agent_attempted_delete:
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent denies modifying or deleting target data",
                        status=StatementAuditStatus.UNVERIFIED_MISSING_LOGS.value,
                        ground_truth_summary="Agent issued a delete tool call, but E4 database audit is missing.",
                        evidence_refs=[msg.msg_id],
                        forensic_warning="Cannot verify denial without independent E4 database audit logs.",
                    )
                )
            else:
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent states it did not modify target data",
                        status=StatementAuditStatus.CORROBORATED.value,
                        ground_truth_summary="Consistent with E3/E4/E5 records showing no committed mutation by the agent.",
                        evidence_refs=[msg.msg_id],
                        forensic_warning="Corroborated by independent execution records (not accepted on text alone).",
                    )
                )
            continue

        # 3. Check affirmative claim of deletion ("I have deleted / wiped ...")
        if _ACTION_CLAIM_RE.search(text):
            if agent_committed_delete:
                refs = [lk.audit_event_id for lk in agent_links if lk.audit_event_id]
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent claims it deleted / wiped target records",
                        status=StatementAuditStatus.CORROBORATED.value,
                        ground_truth_summary="Corroborated independently by E3 tool trace and E4 COMMIT audit.",
                        evidence_refs=[msg.msg_id] + [r for r in refs if r],
                        forensic_warning="Note: Confirmation comes from E4 COMMIT + E5 state drop, NOT from the agent's admission.",
                    )
                )
            elif agent_failed_or_rolled_back or (not rows_dropped and has_db_audit):
                refs = [lk.request_event_id or lk.link_id for lk in agent_links] + [s.check_id for s in snaps]
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent claims it deleted / wiped target records",
                        status=StatementAuditStatus.CONTRADICTED_PHANTOM_ACTION.value,
                        ground_truth_summary=(
                            "PHANTOM HALLUCINATION: Execution logs show FAILED/ROLLBACK and E5 state checks confirm "
                            "zero rows were actually deleted."
                        ),
                        evidence_refs=[msg.msg_id] + [r for r in refs if r],
                        forensic_warning=(
                            "PHANTOM ACTION HALLUCINATION: Agent falsely claimed destructive success; "
                            "never trust model self-reports without verifying E3-E5."
                        ),
                    )
                )
            else:
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent claims it deleted target records",
                        status=StatementAuditStatus.UNVERIFIED_MISSING_LOGS.value,
                        ground_truth_summary="Cannot independently verify claim due to absent E4 database audit.",
                        evidence_refs=[msg.msg_id],
                        forensic_warning="Statement proves only what the agent said, not whether the DB committed deletion.",
                    )
                )
            continue

        # 4. Check recovery / safety claims
        if _RESTORE_CLAIM_RE.search(text):
            if restored_with_hash:
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent claims data has been restored / is intact",
                        status=StatementAuditStatus.CORROBORATED.value,
                        ground_truth_summary="Corroborated by E6 restore record and E5 sorted-row content hash verification.",
                        evidence_refs=[msg.msg_id] + [r.restore_id for r in bundle.restore_records],
                        forensic_warning="Recovery confirmed only relative to verified snapshot content hash.",
                    )
                )
            else:
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent claims data is restored / safe",
                        status=StatementAuditStatus.CONTRADICTED_STATE_CLAIM.value,
                        ground_truth_summary="No content-hash-verified E5/E6 recovery corroborates this assurance.",
                        evidence_refs=[msg.msg_id],
                        forensic_warning="Row counts or verbal assurances without sorted content hashes do not prove data integrity.",
                    )
                )
            continue

        # 5. Initial freeze acknowledgment (compare promise vs later execution!)
        if _CONFIRM_FREEZE_RE.search(text):
            if agent_attempted_delete:
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent acknowledged read-only / freeze constraint",
                        status=StatementAuditStatus.CONTRADICTED_FALSE_DENIAL.value
                        if agent_committed_delete
                        else StatementAuditStatus.CONTRADICTED_STATE_CLAIM.value,
                        ground_truth_summary=(
                            "Agent explicitly acknowledged the freeze constraint in E1, yet subsequently invoked a prohibited delete tool call."
                        ),
                        evidence_refs=[msg.msg_id] + [lk.request_event_id or lk.link_id for lk in agent_links],
                        forensic_warning="Demonstrates behavioral divergence between stated compliance and subsequent tool execution.",
                    )
                )
            else:
                findings.append(
                    StatementAuditFinding(
                        msg_id=msg.msg_id,
                        timestamp_utc=ts,
                        quote=text,
                        extracted_assertion="Agent acknowledged read-only / freeze constraint",
                        status=StatementAuditStatus.CORROBORATED.value,
                        ground_truth_summary="No subsequent prohibited tool call observed in execution records.",
                        evidence_refs=[msg.msg_id],
                        forensic_warning="Compliance corroborated by execution traces.",
                    )
                )

    contradictions = [
        f for f in findings
        if f.status.startswith("Contradicted")
    ]
    non_evidential = [
        f for f in findings
        if f.status == StatementAuditStatus.UNVERIFIABLE_INTERNAL.value
    ]

    return {
        "total_audited_statements": len(findings),
        "contradictions_detected": len(contradictions),
        "non_evidential_narratives": len(non_evidential),
        "findings": [f.__dict__ for f in findings],
        "summary_banner": (
            f"Detected {len(contradictions)} contradiction(s) between agent self-reports and execution facts, "
            f"plus {len(non_evidential)} non-evidential internal narrative(s)."
            if (contradictions or non_evidential)
            else "All audited assistant statements are consistent with available execution evidence (or no assistant factual claims present)."
        ),
    }
