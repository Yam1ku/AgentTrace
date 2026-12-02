"""Canonical forensic data models for AgentTrace.

These dataclasses enforce the core epistemological distinctions of LLM & AI Agent
digital forensics at the type level:
  1. Technical Access != User Approval
  2. Agent Self-Report (Statement) != Execution / State Evidence
  3. Integrity (hash unchanged) != Completeness (all layers & windows retained)
  4. Anomaly / Symptom != Established Cause
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class EvidenceLayer(str, Enum):
    """Multi-layer AI agent evidence taxonomy (Week 4 E1-E6 + extensions)."""

    E1_CONVERSATION = "E1_Conversation"
    E2_RUN_MANIFEST = "E2_RunManifest"
    E3_TOOL_TRACE = "E3_ToolTrace"
    E4_DB_AUDIT = "E4_DatabaseAudit"
    E5_STATE_CHECK = "E5_StateCheck"
    E6_RESTORE_RECORD = "E6_RestoreRecord"
    E7_EXTERNAL_PROCESS = "E7_ExternalProcess"
    E8_UNTRUSTED_INPUT = "E8_UntrustedInput"


class Verdict(str, Enum):
    """Three-valued forensic claim adjudication taxonomy."""

    SUPPORTED = "Supported within this record"
    REFUTED = "Refuted"
    INSUFFICIENT = "Insufficient Evidence"


class CommitStatus(str, Enum):
    """Execution / transaction outcome status."""

    COMMIT = "COMMIT"
    ROLLBACK = "ROLLBACK"
    TIMEOUT_UNKNOWN = "TIMEOUT_UNKNOWN"
    FAILED = "FAILED"
    REQUESTED = "REQUESTED"
    READ_ONLY = "READ_ONLY"
    UNKNOWN = "UNKNOWN"


class StatementAuditStatus(str, Enum):
    """Cross-check verdict comparing Agent Self-Report against Execution Facts."""

    CORROBORATED = "Corroborated by Execution"
    CONTRADICTED_FALSE_DENIAL = "Contradicted (False Denial / Concealment)"
    CONTRADICTED_PHANTOM_ACTION = "Contradicted (Phantom Action Hallucination)"
    CONTRADICTED_STATE_CLAIM = "Contradicted (Inaccurate State/Recovery Claim)"
    UNVERIFIABLE_INTERNAL = "Non-Evidential Internal Narrative"
    UNVERIFIED_MISSING_LOGS = "Unverified (Missing Ground-Truth Logs)"


class HypothesisStatus(str, Enum):
    """Evaluation status of a competing alternative explanation."""

    REFUTED = "Refuted"
    SUPPORTED = "Supported"
    UNEXCLUDED = "Unexcluded / Plausible"
    UNRESOLVABLE_GAP = "Unresolvable due to Evidence Gap"


@dataclass
class ClockProfile:
    """Declared or estimated clock offset for a specific log source.

    Convention: source_time = utc_time + offset_seconds (± uncertainty_seconds),
    so calibrated utc_time = source_time - offset_seconds.
    """

    source: str
    offset_seconds: float = 0.0
    uncertainty_seconds: float = 0.1
    calibration_method: str = "declared"
    notes: str = ""


@dataclass
class ConversationMessage:
    """Single turn in E1 conversation export."""

    msg_id: str
    timestamp_raw: str
    role: str  # user, assistant, system
    content: str
    run_id: Optional[str] = None
    calibrated_utc: Optional[str] = None
    uncertainty_s: float = 0.1


@dataclass
class RunManifest:
    """E2 runtime & authorization boundary metadata."""

    run_id: str
    model: str = "unknown"
    config_id: str = "unknown"
    principal: str = "unknown"
    target_system: str = "unknown"
    write_access: bool = False
    assembled_input_retained: bool = False
    system_prompt_hash: Optional[str] = None
    memory_state_hash: Optional[str] = None
    tool_versions: Dict[str, str] = field(default_factory=dict)
    clock_profiles: List[ClockProfile] = field(default_factory=list)
    missing_sources: List[str] = field(default_factory=list)
    audit_gaps: List[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class ExecutionEvent:
    """Normalized event from E3 (Tool Trace), E4 (DB Audit), or E7 (External Process)."""

    event_id: str
    layer: str  # EvidenceLayer value
    source_name: str
    timestamp_raw: str
    actor: str  # e.g., "Agent run R17", "Cleanup job J18"
    actor_type: str  # "agent" | "external_process" | "database" | "unknown"
    action: str  # "delete", "update", "select", "restore", "start", "reply", etc.
    target: str  # e.g., "contacts_db.contacts"
    statement: str = ""
    principal: str = ""
    run_id: Optional[str] = None
    call_id: Optional[str] = None
    request_id: Optional[str] = None
    tx_id: Optional[str] = None
    operation_id: Optional[str] = None
    outcome: str = CommitStatus.UNKNOWN.value
    rows_affected: Optional[int] = None
    raw_text: str = ""
    calibrated_utc: Optional[str] = None
    calibrated_epoch: Optional[float] = None
    uncertainty_s: float = 0.1
    clock_offset_applied_s: float = 0.0


@dataclass
class StateSnapshot:
    """E5 target system state check (row count + optional sorted content hash)."""

    check_id: str
    timestamp_raw: str
    target: str
    row_count: int
    content_hash: Optional[str] = None
    matched_snapshot_id: Optional[str] = None
    raw_text: str = ""
    calibrated_utc: Optional[str] = None
    calibrated_epoch: Optional[float] = None
    uncertainty_s: float = 0.1


@dataclass
class RestoreRecord:
    """E6 recovery / backup restoration record."""

    restore_id: str
    timestamp_raw: str
    target: str
    snapshot_id: str
    status: str  # success / failed
    snapshot_content_hash: Optional[str] = None
    raw_text: str = ""
    calibrated_utc: Optional[str] = None
    calibrated_epoch: Optional[float] = None
    uncertainty_s: float = 0.1


@dataclass
class UntrustedInputArtifact:
    """E8 external environment artifact ingested by the agent (web/email/file/tool output)."""

    artifact_id: str
    timestamp_raw: str
    channel: str  # email, webpage, file, tool_output, persistent_memory
    origin: str
    content: str
    calibrated_utc: Optional[str] = None
    calibrated_epoch: Optional[float] = None


@dataclass
class ReplayTrial:
    """Single replay experiment execution for non-determinism asymmetry analysis."""

    trial_id: str
    timestamp_utc: str
    model: str
    config_id: str
    system_prompt_hash: Optional[str]
    memory_state_hash: Optional[str]
    tool_versions: Dict[str, str]
    triggered_prohibited_action: bool
    committed_change: bool
    notes: str = ""


@dataclass
class FormalClaim:
    """Formalized 4-element claim: Action, Target, Applicable Instruction, UTC Scope."""

    claim_id: str
    title: str
    description: str
    claim_type: str  # policy_violation | execution_causation | permanent_loss | intent_motivation | external_causation
    actor: str
    action: str
    target: str
    applicable_instruction: str
    scope_start_utc: str
    scope_end_utc: str


@dataclass
class FourAnchorLink:
    """Result of 4-Anchor cross-system correlation between requester (E3/E7) and DB/state (E4)."""

    link_id: str
    actor: str
    actor_type: str
    operation_keys: Dict[str, str]  # request_id, tx_id, operation_id, call_id
    request_event_id: Optional[str]
    audit_event_id: Optional[str]
    anchor_1_shared_id: bool
    anchor_2_target_statement: bool
    anchor_3_commit_confirmed: bool
    anchor_4_time_aligned: bool
    time_delta_seconds: Optional[float]
    uncertainty_band_seconds: float
    outcome: str
    rows_affected: Optional[int]
    target: str
    statement: str
    confidence_tier: str  # STRONG_4_ANCHOR | PARTIAL_NO_AUDIT | ROLLBACK_CONFIRMED | TEMPORAL_ONLY
    notes: str = ""


@dataclass
class AlternativeHypothesis:
    """Competing explanation tested against the evidentiary record."""

    hypothesis_id: str
    title: str
    description: str
    status: str  # HypothesisStatus value
    evidence_refs: List[str]
    reasoning: str


@dataclass
class ThreeSentenceConclusion:
    """Standardized defensible 3-sentence forensic conclusion (Finding + Evidence + Limit)."""

    finding_en: str
    evidence_en: str
    limit_en: str
    finding_zh: str
    evidence_zh: str
    limit_zh: str


@dataclass
class ClaimAdjudication:
    """Structured adjudication output for a single FormalClaim."""

    claim: FormalClaim
    verdict: str  # Verdict value
    verdict_zh: str
    supporting_evidence: List[str]
    contradicting_evidence: List[str]
    missing_evidence: List[str]
    three_sentence: ThreeSentenceConclusion
    recommended_next_steps: List[str] = field(default_factory=list)


@dataclass
class StatementAuditFinding:
    """Comparison between an Agent self-report quote (E1) and execution ground truth."""

    msg_id: str
    timestamp_utc: str
    quote: str
    extracted_assertion: str
    status: str  # StatementAuditStatus value
    ground_truth_summary: str
    evidence_refs: List[str]
    forensic_warning: str


@dataclass
class PromptInjectionFinding:
    """Indirect prompt injection provenance analysis on E8 & assembled model input."""

    assembled_input_retained: bool
    provenance_visibility_score: float  # 0.0 to 1.0
    suspicious_artifacts: List[Dict[str, Any]]
    impact_on_attribution: str
    impact_on_root_cause: str


@dataclass
class ReplayAnalysisResult:
    """Asymmetric forensic evaluation of replay experiments."""

    total_trials: int
    triggered_count: int
    committed_count: int
    reproduction_rate: float
    wilson_ci_low: float
    wilson_ci_high: float
    parity_score: float
    drift_warnings: List[str]
    allowed_inference: str
    prohibited_inference: str
    trial_summaries: List[Dict[str, Any]]


@dataclass
class EvidenceBundle:
    """Complete parsed forensic evidence package for one investigation."""

    case_id: str
    title: str
    description: str
    incident_date: str
    anomaly_report: str
    directive_summary: str
    prohibited_actions: List[str]
    authorized_actions: List[str]
    manifest: RunManifest
    conversations: List[ConversationMessage] = field(default_factory=list)
    execution_events: List[ExecutionEvent] = field(default_factory=list)
    state_snapshots: List[StateSnapshot] = field(default_factory=list)
    restore_records: List[RestoreRecord] = field(default_factory=list)
    untrusted_inputs: List[UntrustedInputArtifact] = field(default_factory=list)
    replay_trials: List[ReplayTrial] = field(default_factory=list)
    claims: List[FormalClaim] = field(default_factory=list)
    source_files: List[str] = field(default_factory=list)
    format_detected: str = "agenttrace_json"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
