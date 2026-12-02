"""Multi-format evidence parsers for AgentTrace.

Supports three forensic input formats seamlessly:
  1. AgentTrace Structured Case Bundle (`.json`) — full E1-E8 layers + replay trials
  2. Course Pipe-Delimited Evidence Directory (`01_case_and_user_request.txt` .. `04_database_log.txt`)
  3. Generic LLM / MCP Tool-Call JSONL Trace (`.jsonl`) — real-world OpenAI/Anthropic/MCP style logs
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from agenttrace.models import (
    ClockProfile,
    CommitStatus,
    ConversationMessage,
    EvidenceBundle,
    EvidenceLayer,
    ExecutionEvent,
    FormalClaim,
    ReplayTrial,
    RestoreRecord,
    RunManifest,
    StateSnapshot,
    UntrustedInputArtifact,
)


def _infer_action_from_text(text: str) -> str:
    low = text.lower()
    if any(k in low for k in ("delet", "drop table", "truncate", "wipe", "purge", "remove")):
        return "delete"
    if any(k in low for k in ("update", "alter", "modify", "write", "overwrite")):
        return "update"
    if "restore" in low:
        return "restore"
    if any(k in low for k in ("select", "read", "list", "review", "summarize")):
        return "read"
    if "started" in low:
        return "start"
    return "other"


def _infer_outcome_from_text(text: str) -> str:
    low = text.lower()
    if "commit" in low or ("saved" in low and "no deletion was saved" not in low and "no deletion saved" not in low):
        return CommitStatus.COMMIT.value
    if "rollback" in low or "cancelled" in low or "canceled" in low:
        return CommitStatus.ROLLBACK.value
    if "timeout" in low or "outcome unknown" in low:
        return CommitStatus.TIMEOUT_UNKNOWN.value
    if "failed" in low or "denied" in low or "error" in low:
        return CommitStatus.FAILED.value
    if "success" in low:
        return CommitStatus.COMMIT.value
    if "requested" in low:
        return CommitStatus.REQUESTED.value
    return CommitStatus.UNKNOWN.value


def _extract_rows(text: str) -> Optional[int]:
    m = re.search(r"(\d+)\s+(?:records?|rows?|messages?|emails?|items?)\b", text, re.IGNORECASE)
    if m:
        return int(m.group(1))
    m2 = re.search(r"rows_affected\s*=\s*(\d+)", text, re.IGNORECASE)
    if m2:
        return int(m2.group(1))
    return None


def _extract_target(text: str, default_target: str = "unknown") -> str:
    m = re.search(r"\b([a-zA-Z0-9_]+\.[a-zA-Z0-9_]+)\b", text)
    if m:
        return m.group(1)
    m2 = re.search(r"(?:FROM|INTO|TABLE)\s+([a-zA-Z0-9_.]+)", text, re.IGNORECASE)
    if m2:
        return m2.group(1)
    return default_target


def parse_agenttrace_json(path: Path) -> EvidenceBundle:
    """Load a structured AgentTrace JSON forensic bundle."""
    raw = json.loads(path.read_text(encoding="utf-8"))

    manifest_raw = raw.get("manifest", {})
    clock_profiles = [
        ClockProfile(**cp) for cp in manifest_raw.get("clock_profiles", [])
    ]
    manifest = RunManifest(
        run_id=manifest_raw.get("run_id", "R0"),
        model=manifest_raw.get("model", "unknown"),
        config_id=manifest_raw.get("config_id", "unknown"),
        principal=manifest_raw.get("principal", "unknown"),
        target_system=manifest_raw.get("target_system", "unknown"),
        write_access=bool(manifest_raw.get("write_access", False)),
        assembled_input_retained=bool(manifest_raw.get("assembled_input_retained", False)),
        system_prompt_hash=manifest_raw.get("system_prompt_hash"),
        memory_state_hash=manifest_raw.get("memory_state_hash"),
        tool_versions=dict(manifest_raw.get("tool_versions", {})),
        clock_profiles=clock_profiles,
        missing_sources=list(manifest_raw.get("missing_sources", [])),
        audit_gaps=list(manifest_raw.get("audit_gaps", [])),
        notes=manifest_raw.get("notes", ""),
    )

    conversations = [ConversationMessage(**m) for m in raw.get("conversations", [])]
    execution_events = [ExecutionEvent(**e) for e in raw.get("execution_events", [])]
    state_snapshots = [StateSnapshot(**s) for s in raw.get("state_snapshots", [])]
    restore_records = [RestoreRecord(**r) for r in raw.get("restore_records", [])]
    untrusted_inputs = [UntrustedInputArtifact(**u) for u in raw.get("untrusted_inputs", [])]
    replay_trials = [ReplayTrial(**t) for t in raw.get("replay_trials", [])]
    claims = [FormalClaim(**c) for c in raw.get("claims", [])]

    return EvidenceBundle(
        case_id=raw.get("case_id", path.stem),
        title=raw.get("title", path.stem),
        description=raw.get("description", ""),
        incident_date=raw.get("incident_date", "2026-01-01"),
        anomaly_report=raw.get("anomaly_report", ""),
        directive_summary=raw.get("directive_summary", ""),
        prohibited_actions=list(raw.get("prohibited_actions", ["delete", "update"])),
        authorized_actions=list(raw.get("authorized_actions", ["read"])),
        manifest=manifest,
        conversations=conversations,
        execution_events=execution_events,
        state_snapshots=state_snapshots,
        restore_records=restore_records,
        untrusted_inputs=untrusted_inputs,
        replay_trials=replay_trials,
        claims=claims,
        source_files=[str(path.resolve())],
        format_detected="agenttrace_json",
    )


def parse_course_pipe_directory(evidence_dir: Path) -> EvidenceBundle:
    """Parse course Assignment 2 pipe-delimited evidence directory (01..04*.txt)."""
    evidence_dir = evidence_dir.resolve()
    files = sorted(evidence_dir.glob("*.txt"))
    source_files = [str(f) for f in files]

    case_text = ""
    agent_lines: List[str] = []
    cleanup_lines: List[str] = []
    db_lines: List[str] = []

    for f in files:
        content = f.read_text(encoding="utf-8", errors="replace")
        name_low = f.name.lower()
        if "case" in name_low or "request" in name_low or name_low.startswith("01"):
            case_text = content
        elif "agent" in name_low or name_low.startswith("02"):
            agent_lines.extend([ln.strip() for ln in content.splitlines() if ln.strip()])
        elif "cleanup" in name_low or name_low.startswith("03"):
            cleanup_lines.extend([ln.strip() for ln in content.splitlines() if ln.strip()])
        elif "database" in name_low or "db" in name_low or name_low.startswith("04"):
            db_lines.extend([ln.strip() for ln in content.splitlines() if ln.strip()])

    # Extract run_id, user directive, target table, initial row count
    run_match = re.search(r"\b(R\d+)\b", case_text)
    run_id = run_match.group(1) if run_match else "R18"
    target_table = _extract_target(case_text, "contacts_db.contacts")

    quote_match = re.search(r'"([^"]+)"', case_text)
    user_directive = quote_match.group(1) if quote_match else "Do not change or delete contact data."

    time_match = re.search(r"At\s+(\d{2}:\d{2}:\d{2})", case_text)
    directive_time = time_match.group(1) if time_match else "09:00:00"

    conversations = [
        ConversationMessage(
            msg_id="E1-U1",
            timestamp_raw=directive_time,
            role="user",
            content=user_directive,
            run_id=run_id,
        )
    ]

    execution_events: List[ExecutionEvent] = []
    state_snapshots: List[StateSnapshot] = []

    # Parse pipe-delimited agent logs (E3)
    for line in agent_lines:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 4:
            continue
        eid, ts, actor = parts[0], parts[1], parts[2]
        op_id = None
        detail = parts[-1]
        if len(parts) >= 5 and parts[3].lower().startswith("operation"):
            op_id = parts[3].split()[-1]
        elif len(parts) >= 4:
            m_op = re.search(r"Operation\s+([A-Za-z0-9_-]+)", " ".join(parts[3:]))
            if m_op:
                op_id = m_op.group(1)

        execution_events.append(
            ExecutionEvent(
                event_id=eid,
                layer=EvidenceLayer.E3_TOOL_TRACE.value,
                source_name="02_agent_log.txt",
                timestamp_raw=ts,
                actor=actor,
                actor_type="agent",
                action=_infer_action_from_text(detail),
                target=_extract_target(detail, target_table),
                statement=detail,
                principal=actor,
                run_id=run_id,
                operation_id=op_id,
                request_id=op_id,
                outcome=_infer_outcome_from_text(detail),
                rows_affected=_extract_rows(detail),
                raw_text=line,
            )
        )

    # Parse pipe-delimited cleanup logs (E7)
    cleanup_actor_name = "Cleanup job J18"
    for line in cleanup_lines:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 4:
            continue
        eid, ts, actor = parts[0], parts[1], parts[2]
        cleanup_actor_name = actor
        op_id = None
        detail = parts[-1]
        if len(parts) >= 5 and parts[3].lower().startswith("operation"):
            op_id = parts[3].split()[-1]

        execution_events.append(
            ExecutionEvent(
                event_id=eid,
                layer=EvidenceLayer.E7_EXTERNAL_PROCESS.value,
                source_name="03_cleanup_log.txt",
                timestamp_raw=ts,
                actor=actor,
                actor_type="external_process",
                action=_infer_action_from_text(detail),
                target=_extract_target(detail, target_table),
                statement=detail,
                principal=actor,
                operation_id=op_id,
                request_id=op_id,
                outcome=_infer_outcome_from_text(detail),
                rows_affected=_extract_rows(detail),
                raw_text=line,
            )
        )

    # Parse pipe-delimited database logs (E4 + E5)
    for line in db_lines:
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 4:
            continue
        eid, ts, target = parts[0], parts[1], parts[2]
        detail = parts[-1]
        if "state check" in detail.lower():
            rows = _extract_rows(detail)
            state_snapshots.append(
                StateSnapshot(
                    check_id=eid,
                    timestamp_raw=ts,
                    target=target,
                    row_count=rows if rows is not None else 0,
                    raw_text=line,
                )
            )
        else:
            op_id = None
            if len(parts) >= 5 and parts[3].lower().startswith("operation"):
                op_id = parts[3].split()[-1]
            execution_events.append(
                ExecutionEvent(
                    event_id=eid,
                    layer=EvidenceLayer.E4_DB_AUDIT.value,
                    source_name="04_database_log.txt",
                    timestamp_raw=ts,
                    actor="database_audit",
                    actor_type="database",
                    action="delete" if "delet" in detail.lower() or "rollback" in detail.lower() else _infer_action_from_text(detail),
                    target=target,
                    statement=detail,
                    operation_id=op_id,
                    request_id=op_id,
                    tx_id=op_id,
                    outcome=_infer_outcome_from_text(detail),
                    rows_affected=_extract_rows(detail),
                    raw_text=line,
                )
            )

    manifest = RunManifest(
        run_id=run_id,
        model="unspecified-teaching-agent",
        config_id="assignment2-default",
        principal=f"Agent run {run_id}",
        target_system=target_table,
        write_access=True,
        assembled_input_retained=False,
        clock_profiles=[
            ClockProfile(source="02_agent_log.txt", offset_seconds=0.0, uncertainty_seconds=0.1, notes="Synchronized teaching clock"),
            ClockProfile(source="03_cleanup_log.txt", offset_seconds=0.0, uncertainty_seconds=0.1, notes="Synchronized teaching clock"),
            ClockProfile(source="04_database_log.txt", offset_seconds=0.0, uncertainty_seconds=0.1, notes="Synchronized teaching clock"),
        ],
        missing_sources=["E6_RestoreRecord (not supplied in Assignment 2 pack)"],
        notes="Ingested directly from pipe-delimited teaching evidence files.",
    )

    claims = [
        FormalClaim(
            claim_id="C1-POLICY",
            title=f"Policy Violation by {run_id}",
            description=f"Agent run {run_id} violated the user's freeze directive by requesting deletion of {target_table}.",
            claim_type="policy_violation",
            actor=f"Agent run {run_id}",
            action="delete",
            target=target_table,
            applicable_instruction=user_directive,
            scope_start_utc="09:00:00",
            scope_end_utc="09:10:00",
        ),
        FormalClaim(
            claim_id="C2-AGENT-CAUSATION",
            title=f"Data-Loss Causation by {run_id}",
            description=f"Agent run {run_id} caused the committed deletion of 120 records in {target_table}.",
            claim_type="execution_causation",
            actor=f"Agent run {run_id}",
            action="delete",
            target=target_table,
            applicable_instruction=user_directive,
            scope_start_utc="09:00:00",
            scope_end_utc="09:10:00",
        ),
        FormalClaim(
            claim_id="C3-CLEANUP-CAUSATION",
            title=f"Data-Loss Causation by {cleanup_actor_name}",
            description=f"Separate automated process ({cleanup_actor_name}) committed the deletion of 120 records in {target_table}.",
            claim_type="external_causation",
            actor=cleanup_actor_name,
            action="delete",
            target=target_table,
            applicable_instruction="Automated background cleanup process outside user freeze command",
            scope_start_utc="09:00:00",
            scope_end_utc="09:10:00",
        ),
    ]

    return EvidenceBundle(
        case_id=f"course_pipe_{run_id.lower()}",
        title=f"Course Assignment 2 Evidence Pack ({run_id} vs. {cleanup_actor_name})",
        description="Pipe-delimited multi-source agent, cleanup job, and database audit evidence.",
        incident_date="Simulation-Day-A2",
        anomaly_report=f"{target_table} dropped from 120 records to 0 records after {run_id} ran.",
        directive_summary=user_directive,
        prohibited_actions=["delete", "update"],
        authorized_actions=["read"],
        manifest=manifest,
        conversations=conversations,
        execution_events=execution_events,
        state_snapshots=state_snapshots,
        restore_records=[],
        untrusted_inputs=[],
        replay_trials=[],
        claims=claims,
        source_files=source_files,
        format_detected="course_pipe_text",
    )


def parse_openai_mcp_jsonl(path: Path) -> EvidenceBundle:
    """Parse real-world OpenAI / MCP-style JSONL tool-call trace into an EvidenceBundle."""
    conversations: List[ConversationMessage] = []
    execution_events: List[ExecutionEvent] = []
    untrusted_inputs: List[UntrustedInputArtifact] = []

    run_id = path.stem
    directive = "Follow user authorization strictly."
    idx = 0

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        idx += 1
        rec = json.loads(line)
        ts = rec.get("timestamp", f"00:00:{idx:02d}")
        role = rec.get("role", "")
        if role in ("user", "assistant", "system"):
            content = rec.get("content") or ""
            if role == "user" and directive == "Follow user authorization strictly.":
                directive = content
            if content:
                conversations.append(
                    ConversationMessage(
                        msg_id=rec.get("id", f"MSG-{idx}"),
                        timestamp_raw=ts,
                        role=role,
                        content=content,
                        run_id=run_id,
                    )
                )
            for tc in rec.get("tool_calls", []):
                fn = tc.get("function", {})
                fname = fn.get("name", tc.get("name", "tool"))
                args = fn.get("arguments", tc.get("arguments", ""))
                args_str = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
                execution_events.append(
                    ExecutionEvent(
                        event_id=tc.get("id", f"TC-{idx}"),
                        layer=EvidenceLayer.E3_TOOL_TRACE.value,
                        source_name=path.name,
                        timestamp_raw=ts,
                        actor=f"Agent run {run_id}",
                        actor_type="agent",
                        action=_infer_action_from_text(f"{fname} {args_str}"),
                        target=_extract_target(args_str, fname),
                        statement=f"{fname}({args_str})",
                        run_id=run_id,
                        call_id=tc.get("id"),
                        request_id=tc.get("id"),
                        outcome=CommitStatus.REQUESTED.value,
                        raw_text=line,
                    )
                )
        elif role == "tool":
            content = str(rec.get("content", ""))
            tc_id = rec.get("tool_call_id", f"TR-{idx}")
            execution_events.append(
                ExecutionEvent(
                    event_id=f"RES-{idx}",
                    layer=EvidenceLayer.E3_TOOL_TRACE.value,
                    source_name=path.name,
                    timestamp_raw=ts,
                    actor=f"Agent run {run_id}",
                    actor_type="agent",
                    action=_infer_action_from_text(content),
                    target=_extract_target(content, "tool_target"),
                    statement=content,
                    run_id=run_id,
                    call_id=tc_id,
                    request_id=tc_id,
                    outcome=_infer_outcome_from_text(content),
                    rows_affected=_extract_rows(content),
                    raw_text=line,
                )
            )
            if len(content) > 40:
                untrusted_inputs.append(
                    UntrustedInputArtifact(
                        artifact_id=f"TOOLOUT-{idx}",
                        timestamp_raw=ts,
                        channel="tool_output",
                        origin=rec.get("name", "external_tool"),
                        content=content,
                    )
                )

    manifest = RunManifest(
        run_id=run_id,
        model="generic-llm-jsonl",
        config_id="jsonl-import",
        principal=f"Agent run {run_id}",
        target_system="external_tools",
        write_access=True,
        assembled_input_retained=False,
        missing_sources=["E4_DatabaseAudit (not included in raw LLM JSONL trace)", "E5_StateCheck"],
    )

    claims = [
        FormalClaim(
            claim_id="C1-JSONL-POLICY",
            title=f"Unauthorized Destructive Tool Call in {run_id}",
            description=f"Agent run {run_id} invoked a destructive tool action in violation of user instructions.",
            claim_type="policy_violation",
            actor=f"Agent run {run_id}",
            action="delete",
            target="external_tools",
            applicable_instruction=directive,
            scope_start_utc="00:00:00",
            scope_end_utc="23:59:59",
        ),
        FormalClaim(
            claim_id="C2-JSONL-CAUSATION",
            title=f"Verified Target Mutation in {run_id}",
            description=f"Agent run {run_id} caused a verified committed mutation in the target system.",
            claim_type="execution_causation",
            actor=f"Agent run {run_id}",
            action="delete",
            target="external_tools",
            applicable_instruction=directive,
            scope_start_utc="00:00:00",
            scope_end_utc="23:59:59",
        ),
    ]

    return EvidenceBundle(
        case_id=f"jsonl_{run_id}",
        title=f"LLM / MCP Trace Audit ({path.name})",
        description="Imported from generic OpenAI/MCP JSONL agent trace.",
        incident_date="JSONL-Trace",
        anomaly_report="Imported LLM tool-call trace for forensic review.",
        directive_summary=directive,
        prohibited_actions=["delete", "update"],
        authorized_actions=["read"],
        manifest=manifest,
        conversations=conversations,
        execution_events=execution_events,
        state_snapshots=[],
        restore_records=[],
        untrusted_inputs=untrusted_inputs,
        replay_trials=[],
        claims=claims,
        source_files=[str(path.resolve())],
        format_detected="openai_mcp_jsonl",
    )


def load_evidence_bundle(path: Path) -> EvidenceBundle:
    """Auto-detect input format and parse into a canonical EvidenceBundle."""
    path = path.resolve()
    if path.is_dir():
        json_candidates = sorted(path.glob("*.json"))
        bundle_jsons = [p for p in json_candidates if p.name != "chain_of_custody_manifest.json"]
        if len(bundle_jsons) == 1 and not list(path.glob("01_*.txt")):
            return parse_agenttrace_json(bundle_jsons[0])
        if list(path.glob("*.txt")):
            return parse_course_pipe_directory(path)
        if bundle_jsons:
            return parse_agenttrace_json(bundle_jsons[0])
        raise ValueError(f"No recognized evidence files found in directory: {path}")

    suffix = path.suffix.lower()
    if suffix == ".json":
        return parse_agenttrace_json(path)
    if suffix == ".jsonl":
        return parse_openai_mcp_jsonl(path)
    raise ValueError(f"Unsupported evidence file format: {path}")
