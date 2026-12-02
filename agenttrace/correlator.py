"""4-Anchor Cross-System Correlation & Causal Graph Engine.

Implements the exact Week 4 4-Anchor Lock (四重一致性锁定):
  Anchor 1: Shared Execution Identifiers (request_id / tx_id / operation_id)
  Anchor 2: Target & Statement Consistency (database.table + operation match)
  Anchor 3: Transaction Commit Semantics (COMMIT vs. ROLLBACK vs. TIMEOUT/FAILED)
  Anchor 4: Calibrated UTC Alignment (within combined ±uncertainty band)

Enforces strict anti-conflation:
  - Never attributes an E4 DB commit purely via shared service principal (e.g., agent_service)
  - Never bleeds identifiers across distinct runs
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set, Tuple

from agenttrace.models import (
    CommitStatus,
    EvidenceBundle,
    EvidenceLayer,
    ExecutionEvent,
    FourAnchorLink,
)


def _normalize_target(target: str) -> str:
    return target.strip().lower()


def _targets_match(t1: str, t2: str) -> bool:
    a, b = _normalize_target(t1), _normalize_target(t2)
    if not a or not b or a == "unknown" or b == "unknown":
        return False
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def _statements_compatible(req: ExecutionEvent, audit: ExecutionEvent) -> bool:
    if req.action == audit.action and req.action != "other":
        return True
    s1 = req.statement.strip().lower()
    s2 = audit.statement.strip().lower()
    if s1 and s2 and (s1 == s2 or s1 in s2 or s2 in s1):
        return True
    if "delete" in s1 and ("delete" in s2 or "rollback" in s2):
        return True
    return False


def _shared_id_keys(a: ExecutionEvent, b: ExecutionEvent) -> Dict[str, str]:
    keys: Dict[str, str] = {}
    if a.request_id and b.request_id and a.request_id == b.request_id:
        keys["request_id"] = a.request_id
    if a.tx_id and b.tx_id and a.tx_id == b.tx_id:
        keys["tx_id"] = a.tx_id
    if a.operation_id and b.operation_id and a.operation_id == b.operation_id:
        keys["operation_id"] = a.operation_id
    if a.call_id and b.call_id and a.call_id == b.call_id:
        keys["call_id"] = a.call_id
    # Cross-field match when pipe logs store operation_id as request/tx
    if not keys:
        a_ids = {x for x in (a.request_id, a.tx_id, a.operation_id) if x}
        b_ids = {x for x in (b.request_id, b.tx_id, b.operation_id) if x}
        overlap = a_ids & b_ids
        if overlap:
            keys["operation_id"] = sorted(overlap)[0]
    return keys


def _group_requester_events(events: List[ExecutionEvent]) -> List[List[ExecutionEvent]]:
    """Group multiple E3 or E7 log lines belonging to the same invocation (request + reply)."""
    groups: Dict[str, List[ExecutionEvent]] = {}
    ungrouped: List[List[ExecutionEvent]] = []

    for ev in events:
        if ev.layer not in (EvidenceLayer.E3_TOOL_TRACE.value, EvidenceLayer.E7_EXTERNAL_PROCESS.value):
            continue
        if ev.action == "start":
            continue
        key = ev.operation_id or ev.request_id or ev.tx_id or ev.call_id
        if key:
            gkey = f"{ev.actor}::{key}"
            groups.setdefault(gkey, []).append(ev)
        else:
            ungrouped.append([ev])

    result = list(groups.values()) + ungrouped
    return result


def correlate_evidence(bundle: EvidenceBundle) -> Dict[str, Any]:
    """Run 4-Anchor correlation across E3/E7 requester logs and E4 database audit logs."""
    db_audits = [
        ev for ev in bundle.execution_events
        if ev.layer == EvidenceLayer.E4_DB_AUDIT.value
    ]
    requester_groups = _group_requester_events(bundle.execution_events)

    links: List[FourAnchorLink] = []
    matched_audit_ids: Set[str] = set()
    link_idx = 0

    for grp in requester_groups:
        link_idx += 1
        # Merge request + reply metadata for this invocation
        grp_sorted = sorted(grp, key=lambda x: (x.calibrated_epoch or 0.0, x.event_id))
        primary = grp_sorted[0]
        reply = grp_sorted[-1]

        merged = ExecutionEvent(
            event_id="+".join(e.event_id for e in grp_sorted),
            layer=primary.layer,
            source_name=primary.source_name,
            timestamp_raw=reply.timestamp_raw,
            actor=primary.actor,
            actor_type=primary.actor_type,
            action=next((e.action for e in grp_sorted if e.action in ("delete", "update", "restore")), primary.action),
            target=next((e.target for e in grp_sorted if e.target and e.target != "unknown"), primary.target),
            statement=next((e.statement for e in grp_sorted if "delet" in e.statement.lower() or "update" in e.statement.lower() or "select" in e.statement.lower()), primary.statement),
            principal=primary.principal,
            run_id=primary.run_id,
            call_id=next((e.call_id for e in grp_sorted if e.call_id), None),
            request_id=next((e.request_id for e in grp_sorted if e.request_id), None),
            tx_id=next((e.tx_id for e in grp_sorted if e.tx_id), None),
            operation_id=next((e.operation_id for e in grp_sorted if e.operation_id), None),
            outcome=reply.outcome if reply.outcome != CommitStatus.UNKNOWN.value else primary.outcome,
            rows_affected=next((e.rows_affected for e in reversed(grp_sorted) if e.rows_affected is not None), None),
            raw_text=" ; ".join(e.raw_text for e in grp_sorted),
            calibrated_utc=reply.calibrated_utc,
            calibrated_epoch=reply.calibrated_epoch,
            uncertainty_s=reply.uncertainty_s,
        )

        # Find matching E4 DB audit record STRICTLY by shared execution IDs first
        best_audit: Optional[ExecutionEvent] = None
        best_keys: Dict[str, str] = {}
        for audit in db_audits:
            keys = _shared_id_keys(merged, audit)
            if keys:
                best_audit = audit
                best_keys = keys
                break

        if best_audit is not None:
            matched_audit_ids.add(best_audit.event_id)
            a1_shared = True
            a2_target = _targets_match(merged.target, best_audit.target) and _statements_compatible(merged, best_audit)
            a3_commit = best_audit.outcome == CommitStatus.COMMIT.value
            unc_band = round(merged.uncertainty_s + best_audit.uncertainty_s, 3)

            # Check calibrated time alignment against any event in the requester group
            deltas = [
                abs((best_audit.calibrated_epoch or 0.0) - (e.calibrated_epoch or 0.0))
                for e in grp_sorted
                if e.calibrated_epoch is not None and best_audit.calibrated_epoch is not None
            ]
            min_delta = round(min(deltas), 3) if deltas else None
            # Aligned if within <= max(1.5 s, uncertainty band) for synchronous request/commit
            a4_time = (min_delta is not None) and (min_delta <= max(1.5, unc_band))

            final_outcome = best_audit.outcome
            final_rows = best_audit.rows_affected if best_audit.rows_affected is not None else merged.rows_affected

            if a1_shared and a2_target and a3_commit and a4_time:
                tier = "STRONG_4_ANCHOR_COMMIT"
                note = "All 4 anchors locked (Shared ID + Target/Statement + COMMIT + Calibrated UTC)."
            elif a1_shared and best_audit.outcome == CommitStatus.ROLLBACK.value:
                tier = "STRONG_ID_ROLLBACK_CONFIRMED"
                note = "Shared ID confirmed in DB audit with ROLLBACK; no persistent mutation saved by this operation."
            elif a1_shared and a3_commit:
                tier = "STRONG_ID_COMMIT_TIME_WARN"
                note = "Shared ID and COMMIT confirmed, with minor timestamp separation."
            else:
                tier = "PARTIAL_AUDIT_MATCH"
                note = f"Linked by shared ID ({best_keys}); DB audit outcome is {best_audit.outcome}."

            links.append(
                FourAnchorLink(
                    link_id=f"LINK-{link_idx:02d}",
                    actor=merged.actor,
                    actor_type=merged.actor_type,
                    operation_keys=best_keys,
                    request_event_id=merged.event_id,
                    audit_event_id=best_audit.event_id,
                    anchor_1_shared_id=a1_shared,
                    anchor_2_target_statement=a2_target,
                    anchor_3_commit_confirmed=a3_commit,
                    anchor_4_time_aligned=a4_time,
                    time_delta_seconds=min_delta,
                    uncertainty_band_seconds=unc_band,
                    outcome=final_outcome,
                    rows_affected=final_rows,
                    target=best_audit.target or merged.target,
                    statement=best_audit.statement or merged.statement,
                    confidence_tier=tier,
                    notes=note,
                )
            )
        else:
            # No E4 DB audit match! Enforce strict forensic boundary.
            op_keys = {}
            if merged.request_id:
                op_keys["request_id"] = merged.request_id
            if merged.tx_id:
                op_keys["tx_id"] = merged.tx_id
            if merged.operation_id:
                op_keys["operation_id"] = merged.operation_id
            if merged.call_id:
                op_keys["call_id"] = merged.call_id

            if merged.outcome == CommitStatus.TIMEOUT_UNKNOWN.value:
                tier = "UNRESOLVED_TIMEOUT_NO_AUDIT"
                note = (
                    "Tool returned TIMEOUT / outcome unknown and no matching E4 DB audit exists. "
                    "Cannot prove either COMMIT or ROLLBACK."
                )
            elif merged.outcome in (CommitStatus.FAILED.value, CommitStatus.ROLLBACK.value):
                tier = "TOOL_REPORTED_FAILURE_NO_DB_COMMIT"
                note = "Tool trace recorded failure/rejection and no DB audit commit was observed."
            else:
                tier = "UNVERIFIED_NO_DB_AUDIT"
                note = "Requester tool log present, but independent E4 DB audit confirmation is absent."

            links.append(
                FourAnchorLink(
                    link_id=f"LINK-{link_idx:02d}",
                    actor=merged.actor,
                    actor_type=merged.actor_type,
                    operation_keys=op_keys,
                    request_event_id=merged.event_id,
                    audit_event_id=None,
                    anchor_1_shared_id=False,
                    anchor_2_target_statement=False,
                    anchor_3_commit_confirmed=False,
                    anchor_4_time_aligned=False,
                    time_delta_seconds=None,
                    uncertainty_band_seconds=merged.uncertainty_s,
                    outcome=merged.outcome,
                    rows_affected=merged.rows_affected,
                    target=merged.target,
                    statement=merged.statement,
                    confidence_tier=tier,
                    notes=note,
                )
            )

    # Check for orphan E4 DB audit events not matched to any requester
    orphan_audits = [ev for ev in db_audits if ev.event_id not in matched_audit_ids]

    # Build Causal & Attribution Graph (nodes + edges for Web Workbench SVG & reporting)
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []

    nodes.append({"id": "USER_DIRECTIVE", "label": "E1 User Directive", "kind": "directive", "detail": bundle.directive_summary})
    nodes.append({"id": f"AGENT_{bundle.manifest.run_id}", "label": f"Agent Run {bundle.manifest.run_id}", "kind": "agent", "detail": f"principal={bundle.manifest.principal}, write={bundle.manifest.write_access}"})
    edges.append({"from": "USER_DIRECTIVE", "to": f"AGENT_{bundle.manifest.run_id}", "label": "Task + Freeze Constraint", "strength": "POLICY"})

    if bundle.untrusted_inputs:
        for art in bundle.untrusted_inputs:
            nid = f"EXT_{art.artifact_id}"
            nodes.append({"id": nid, "label": f"E8 {art.channel}", "kind": "untrusted", "detail": art.origin})
            edges.append({"from": nid, "to": f"AGENT_{bundle.manifest.run_id}", "label": "Untrusted Input", "strength": "CONTEXT"})

    external_actors_added: Set[str] = set()
    target_node_id = f"TARGET_{bundle.manifest.target_system}"
    nodes.append({"id": target_node_id, "label": f"Target: {bundle.manifest.target_system}", "kind": "target", "detail": "State & Audit Boundary"})

    for lk in links:
        if lk.actor_type == "agent":
            src_id = f"AGENT_{bundle.manifest.run_id}"
        else:
            src_id = f"PROC_{lk.actor.replace(' ', '_')}"
            if src_id not in external_actors_added:
                external_actors_added.add(src_id)
                nodes.append({"id": src_id, "label": lk.actor, "kind": "external_process", "detail": "Independent process"})

        op_node_id = f"OP_{lk.link_id}"
        keys_str = ", ".join(f"{k}={v}" for k, v in lk.operation_keys.items()) or "no-id"
        nodes.append({"id": op_node_id, "label": f"{lk.link_id} ({keys_str})", "kind": "operation", "detail": f"{lk.outcome} | {lk.confidence_tier}"})
        edges.append({"from": src_id, "to": op_node_id, "label": f"Invoked ({lk.request_event_id})", "strength": "TOOL_CALL"})
        edges.append(
            {
                "from": op_node_id,
                "to": target_node_id,
                "label": f"{lk.outcome} ({lk.audit_event_id or 'NO E4 AUDIT'})",
                "strength": "STRONG_COMMIT" if lk.anchor_3_commit_confirmed else ("ROLLBACK" if lk.outcome == CommitStatus.ROLLBACK.value else "UNRESOLVED"),
            }
        )

    if bundle.restore_records:
        for rec in bundle.restore_records:
            rnid = f"RESTORE_{rec.restore_id}"
            nodes.append({"id": rnid, "label": f"E6 Restore {rec.snapshot_id}", "kind": "restore", "detail": rec.status})
            edges.append({"from": rnid, "to": target_node_id, "label": f"Restored ({rec.status})", "strength": "RECOVERY"})

    return {
        "links": [lk.__dict__ for lk in links],
        "link_objects": links,
        "orphan_db_audits": [ev.__dict__ for ev in orphan_audits],
        "causal_graph": {"nodes": nodes, "edges": edges},
    }
