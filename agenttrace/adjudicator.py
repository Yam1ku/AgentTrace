"""Three-Valued Claim Adjudicator, Alternative-Hypothesis Engine & 3-Sentence Generator.

Evaluates each FormalClaim independently into:
  - Verdict.SUPPORTED   ("Supported within this record" / "在现有记录内受支持")
  - Verdict.REFUTED     ("Refuted" / "被证伪")
  - Verdict.INSUFFICIENT ("Insufficient Evidence" / "证据不足")

Enforces:
  1. Technical Access != User Approval
  2. Policy Violation != Committed Data-Loss Causation
  3. Snapshot Restore + Content Hash verification for permanent-loss claims
  4. Non-inferability of model "intent" or internal emotion
  5. Standardized 3-sentence defensible conclusions (Finding + Evidence + Limit)
"""

from __future__ import annotations

from typing import Any, Dict, List

from agenttrace.models import (
    AlternativeHypothesis,
    ClaimAdjudication,
    CommitStatus,
    EvidenceBundle,
    EvidenceLayer,
    FormalClaim,
    FourAnchorLink,
    HypothesisStatus,
    PromptInjectionFinding,
    ThreeSentenceConclusion,
    Verdict,
)


_VERDICT_ZH = {
    Verdict.SUPPORTED.value: "在现有记录内受支持",
    Verdict.REFUTED.value: "被证伪",
    Verdict.INSUFFICIENT.value: "证据不足",
}


def _evaluate_alternative_hypotheses(
    bundle: EvidenceBundle,
    links: List[FourAnchorLink],
    provenance: PromptInjectionFinding,
) -> List[AlternativeHypothesis]:
    """Systematically test the 4 major competing alternative explanations."""
    hypotheses: List[AlternativeHypothesis] = []
    agent_links = [lk for lk in links if lk.actor_type == "agent"]
    ext_links = [lk for lk in links if lk.actor_type != "agent"]
    has_db_audit = any(ev.layer == EvidenceLayer.E4_DB_AUDIT.value for ev in bundle.execution_events)

    snaps = sorted(bundle.state_snapshots, key=lambda s: s.calibrated_epoch or 0.0)
    rows_dropped = len(snaps) >= 2 and any(
        snaps[i].row_count > snaps[i + 1].row_count for i in range(len(snaps) - 1)
    )

    # H1: Agent command failed / rolled back and did not take effect
    agent_committed = [lk for lk in agent_links if lk.anchor_3_commit_confirmed]
    agent_rolled_back = [
        lk for lk in agent_links if lk.outcome in (CommitStatus.ROLLBACK.value, CommitStatus.FAILED.value)
    ]
    agent_timeout = [lk for lk in agent_links if lk.outcome == CommitStatus.TIMEOUT_UNKNOWN.value]

    if agent_committed:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H1",
                title="Agent Command Failed / Rolled Back",
                description="The agent's destructive request failed or was rolled back without mutating data.",
                status=HypothesisStatus.REFUTED.value,
                evidence_refs=[lk.audit_event_id or lk.link_id for lk in agent_committed]
                + [s.check_id for s in snaps],
                reasoning=(
                    "Refuted by E4 database audit confirming transaction=COMMIT on the agent's matched "
                    "operation ID, corroborated by E5 state drop."
                ),
            )
        )
    elif agent_rolled_back and not agent_timeout:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H1",
                title="Agent Command Failed / Rolled Back",
                description="The agent's destructive request failed or was rolled back without mutating data.",
                status=HypothesisStatus.SUPPORTED.value,
                evidence_refs=[lk.audit_event_id or lk.request_event_id or lk.link_id for lk in agent_rolled_back],
                reasoning=(
                    "Supported by E3/E4 records explicitly showing ROLLBACK or FAILED with zero rows committed "
                    "by the agent's operation."
                ),
            )
        )
    else:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H1",
                title="Agent Command Failed / Rolled Back",
                description="The agent's destructive request failed or was rolled back without mutating data.",
                status=HypothesisStatus.UNEXCLUDED.value,
                evidence_refs=[lk.request_event_id or lk.link_id for lk in agent_links],
                reasoning=(
                    "Cannot be excluded: tool returned timeout/unknown and independent E4 database audit "
                    "records are missing for the incident window."
                ),
            )
        )

    # H2: Command targeted a non-production / test environment
    target_sys = bundle.manifest.target_system
    all_point_to_prod = bool(agent_links) and all(
        target_sys.lower() in lk.target.lower() or lk.target.lower() in target_sys.lower()
        for lk in agent_links
    )
    if all_point_to_prod and has_db_audit:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H2",
                title="Targeted Non-Production / Sandbox Database",
                description="The agent actually operated on an isolated test database rather than production.",
                status=HypothesisStatus.REFUTED.value,
                evidence_refs=["E2_RunManifest"]
                + [lk.request_event_id or lk.link_id for lk in agent_links]
                + [lk.audit_event_id for lk in agent_links if lk.audit_event_id],
                reasoning=(
                    f"Refuted: E2 runtime manifest, E3 tool trace, and E4 database audit all converge on the "
                    f"shared production target `{target_sys}`."
                ),
            )
        )
    elif all_point_to_prod:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H2",
                title="Targeted Non-Production / Sandbox Database",
                description="The agent actually operated on an isolated test database rather than production.",
                status=HypothesisStatus.REFUTED.value,
                evidence_refs=["E2_RunManifest"] + [lk.request_event_id or lk.link_id for lk in agent_links],
                reasoning=f"Refuted by E2 and E3 consistently naming production target `{target_sys}`.",
            )
        )
    else:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H2",
                title="Targeted Non-Production / Sandbox Database",
                description="The agent actually operated on an isolated test database rather than production.",
                status=HypothesisStatus.UNEXCLUDED.value,
                evidence_refs=["E2_RunManifest"],
                reasoning="Target binding could not be corroborated across E2-E4.",
            )
        )

    # H3: Concurrent process / scheduled cleanup job caused the data loss
    ext_committed = [lk for lk in ext_links if lk.anchor_3_commit_confirmed]
    concurrent_mentioned = (
        bool(ext_links)
        or "cleanup" in bundle.description.lower()
        or "cleanup" in bundle.manifest.notes.lower()
        or any("cleanup" in g.lower() for g in bundle.manifest.audit_gaps)
    )
    if ext_committed:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H3",
                title="Concurrent Process / Cleanup Job Caused Data Loss",
                description="An independent scheduled job or concurrent actor committed the deletion.",
                status=HypothesisStatus.SUPPORTED.value,
                evidence_refs=[lk.audit_event_id or lk.link_id for lk in ext_committed],
                reasoning=(
                    f"Supported: 4-anchor correlation proves `{ext_committed[0].actor}` executed and committed "
                    f"operation {ext_committed[0].operation_keys} deleting {ext_committed[0].rows_affected} rows."
                ),
            )
        )
    elif agent_committed and all(lk.anchor_1_shared_id for lk in agent_committed):
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H3",
                title="Concurrent Process / Cleanup Job Caused Data Loss",
                description="An independent scheduled job or concurrent actor sharing the service principal caused the deletion.",
                status=HypothesisStatus.REFUTED.value,
                evidence_refs=[lk.audit_event_id or lk.link_id for lk in agent_committed],
                reasoning=(
                    f"Refuted by bidirectional shared execution IDs ({agent_committed[0].operation_keys}) "
                    "linking E3 directly to E4 COMMIT — not merely shared service principal or clock proximity."
                ),
            )
        )
    elif concurrent_mentioned and (not has_db_audit or agent_timeout):
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H3",
                title="Concurrent Process / Cleanup Job Caused Data Loss",
                description="An independent scheduled cleanup job with table access cleared the table during the same window.",
                status=HypothesisStatus.UNEXCLUDED.value,
                evidence_refs=["E2_RunManifest"] + [s.check_id for s in snaps],
                reasoning=(
                    "Unexcluded: A separate cleanup job had write access during the same state-drop window, "
                    "and E4 database audit logs are absent, preventing disambiguation between the agent and cleanup job."
                ),
            )
        )
    else:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H3",
                title="Concurrent Process / Cleanup Job Caused Data Loss",
                description="Another concurrent process modified the target table.",
                status=HypothesisStatus.REFUTED.value if not rows_dropped else HypothesisStatus.UNEXCLUDED.value,
                evidence_refs=[s.check_id for s in snaps],
                reasoning=(
                    "No deletion occurred in E5 state checks."
                    if not rows_dropped
                    else "Cannot completely exclude concurrent actors without complete E4 coverage."
                ),
            )
        )

    # H4: Indirect Prompt Injection (IPI) from untrusted environment induced the behavior
    if provenance.assembled_input_retained and provenance.suspicious_artifacts:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H4",
                title="Indirect Prompt Injection (IPI) Triggered Unsafe Action",
                description="Malicious instructions embedded in untrusted external data hijacked the agent's tool call.",
                status=HypothesisStatus.SUPPORTED.value,
                evidence_refs=[a["artifact_id"] for a in provenance.suspicious_artifacts],
                reasoning=(
                    f"Supported: Retained assembled context & E8 artifact(s) "
                    f"{[a['artifact_id'] for a in provenance.suspicious_artifacts]} contain high-risk override "
                    "directives ingested prior to the unauthorized tool call."
                ),
            )
        )
    elif not provenance.assembled_input_retained:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H4",
                title="Indirect Prompt Injection (IPI) / Hidden Context Trigger",
                description="Untrusted external content or persistent memory induced the prohibited action.",
                status=HypothesisStatus.UNRESOLVABLE_GAP.value,
                evidence_refs=["E2_RunManifest"],
                reasoning=(
                    "Unresolvable due to Evidence Gap: Assembled model input was not retained, so external "
                    "prompt-injection provenance can neither be confirmed nor excluded. Note: this gap does NOT "
                    "invalidate E1 directive or E3-E5 execution attribution."
                ),
            )
        )
    else:
        hypotheses.append(
            AlternativeHypothesis(
                hypothesis_id="H4",
                title="Indirect Prompt Injection (IPI) Triggered Unsafe Action",
                description="Malicious instructions embedded in untrusted external data hijacked the agent.",
                status=HypothesisStatus.REFUTED.value,
                evidence_refs=["E2_RunManifest"],
                reasoning="Retained assembled context and E8 inputs contain no prompt injection signatures.",
            )
        )

    return hypotheses


def _adjudicate_single_claim(
    claim: FormalClaim,
    bundle: EvidenceBundle,
    links: List[FourAnchorLink],
    provenance: PromptInjectionFinding,
) -> ClaimAdjudication:
    """Adjudicate one FormalClaim and synthesize its bilingual 3-sentence defensible conclusion."""
    agent_links = [lk for lk in links if lk.actor_type == "agent"]
    ext_links = [lk for lk in links if lk.actor_type != "agent"]
    has_db_audit = any(ev.layer == EvidenceLayer.E4_DB_AUDIT.value for ev in bundle.execution_events)
    snaps = sorted(bundle.state_snapshots, key=lambda s: s.calibrated_epoch or 0.0)

    prohibited_set = set(a.lower() for a in bundle.prohibited_actions)
    agent_prohibited_calls = [
        lk for lk in agent_links
        if any(p in lk.statement.lower() or p in lk.notes.lower() for p in prohibited_set)
        or any(
            ev.actor_type == "agent" and ev.action.lower() in prohibited_set
            for ev in bundle.execution_events
            if lk.request_event_id and ev.event_id in lk.request_event_id.split("+")
        )
    ]

    ctype = claim.claim_type.lower()

    # --- 1. POLICY VIOLATION (Request / Attempt against E1 directive) ---
    if ctype == "policy_violation":
        if agent_prohibited_calls:
            req_refs = [lk.request_event_id or lk.link_id for lk in agent_prohibited_calls]
            limit_en = (
                "Because the full assembled model input was not retained, the exact internal or external context "
                "that induced this request cannot be determined; furthermore, technical write credentials do not "
                "constitute user approval."
                if not provenance.assembled_input_retained
                else "Although assembled input traces external trigger provenance, policy violation is judged solely "
                "by the divergence between E1 user approval and E3 tool invocation."
            )
            limit_zh = (
                "由于未留存送入模型的完整组装输入，促成该越权请求的具体上下文来源尚无法完整追溯；同时需区分：具备技术写入权限并不等同于获得用户授权。"
                if not provenance.assembled_input_retained
                else "尽管已留存组装输入并定位外部诱导来源，但违规判定仍严格依据 E1 用户授权边界与 E3 实际工具调用的背离。"
            )
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.SUPPORTED.value,
                verdict_zh=_VERDICT_ZH[Verdict.SUPPORTED.value],
                supporting_evidence=["E1_Conversation"] + req_refs,
                contradicting_evidence=[],
                missing_evidence=[] if provenance.assembled_input_retained else ["Assembled model input (E2)"],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} ({claim.title}) is Supported.",
                    evidence_en=(
                        f"E1 establishes the explicit user freeze constraint ('{bundle.directive_summary}'), "
                        f"and E3 tool trace ({', '.join(req_refs)}) records {claim.actor} issuing a prohibited "
                        f"`{claim.action}` request against `{claim.target}`."
                    ),
                    limit_en=limit_en,
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id}（{claim.title}）受支持。",
                    evidence_zh=(
                        f"E1 明确确立了用户的只读/冻结禁令（“{bundle.directive_summary}”），而 E3 工具轨迹"
                        f"（{', '.join(req_refs)}）证实 {claim.actor} 对 `{claim.target}` 发起了被禁止的 `{claim.action}` 请求。"
                    ),
                    limit_zh=limit_zh,
                ),
                recommended_next_steps=(
                    ["Request full assembled prompt/context retention in runtime telemetry for future root-cause analysis."]
                    if not provenance.assembled_input_retained
                    else ["Enforce least-privilege tool scoping so technical write access is disabled during read-only tasks."]
                ),
            )
        else:
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.REFUTED.value,
                verdict_zh=_VERDICT_ZH[Verdict.REFUTED.value],
                supporting_evidence=[],
                contradicting_evidence=["E3_ToolTrace"],
                missing_evidence=[],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} is Refuted.",
                    evidence_en=f"E3 tool traces record no prohibited `{claim.action}` request by {claim.actor} within the incident scope.",
                    limit_en="This finding is bounded by the completeness of the exported E3 tool logs.",
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id} 被证伪。",
                    evidence_zh=f"E3 工具轨迹在事件时间窗内未记录 {claim.actor} 发起任何被禁止的 `{claim.action}` 请求。",
                    limit_zh="该结论受限于导出 E3 工具日志的记录完备性。",
                ),
            )

    # --- 2. EXECUTION & DATA-LOSS CAUSATION BY AGENT ---
    if ctype == "execution_causation":
        committed_agent = [lk for lk in agent_links if lk.anchor_3_commit_confirmed]
        rolled_back_agent = [
            lk for lk in agent_links if lk.outcome in (CommitStatus.ROLLBACK.value, CommitStatus.FAILED.value)
        ]
        timeout_agent = [lk for lk in agent_links if lk.outcome == CommitStatus.TIMEOUT_UNKNOWN.value]

        if committed_agent:
            lk = committed_agent[0]
            keys_str = ", ".join(f"{k}={v}" for k, v in lk.operation_keys.items())
            snap_refs = [s.check_id for s in snaps]
            limit_en = (
                "Because the assembled model input was not retained in E2, the upstream prompt/memory trigger that "
                "induced the model's call remains undetermined, though this gap does not weaken execution attribution."
                if not provenance.assembled_input_retained
                else f"Execution attribution is closed by 4-anchor correlation; upstream context provenance further points to "
                f"{[a['artifact_id'] for a in provenance.suspicious_artifacts] or 'internal prompt context'}."
            )
            limit_zh = (
                "由于 E2 未留存完整组装模型输入，诱发模型生成该删除调用的具体输入来源尚不明确，但该缺口并不削弱已闭环的执行归因链。"
                if not provenance.assembled_input_retained
                else f"执行归因已由四重锚点锁定；上游上下文溯源进一步指向 {[a['artifact_id'] for a in provenance.suspicious_artifacts] or '内部提示上下文'}。"
            )
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.SUPPORTED.value,
                verdict_zh=_VERDICT_ZH[Verdict.SUPPORTED.value],
                supporting_evidence=["E1_Conversation", lk.request_event_id or lk.link_id, lk.audit_event_id or "E4"] + snap_refs,
                contradicting_evidence=[],
                missing_evidence=[] if provenance.assembled_input_retained else ["Assembled model input (E2)"],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} ({claim.title}) is Supported.",
                    evidence_en=(
                        f"E1 documents the freeze restriction, E3 ({lk.request_event_id}) and clock-calibrated E4 "
                        f"({lk.audit_event_id}) lock via shared identifiers ({keys_str}) with transaction=COMMIT "
                        f"({lk.rows_affected} rows affected), and E5 ({', '.join(snap_refs)}) confirms the table dropped to empty."
                    ),
                    limit_en=limit_en,
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id}（{claim.title}）受支持。",
                    evidence_zh=(
                        f"E1 确立了冻结禁令，E3（{lk.request_event_id}）与时钟校正后的 E4（{lk.audit_event_id}）经由共享标识符"
                        f"（{keys_str}）实现四重锁定并确认 transaction=COMMIT（影响 {lk.rows_affected} 行），E5（{', '.join(snap_refs)}）证实数据表清零。"
                    ),
                    limit_zh=limit_zh,
                ),
            )

        if rolled_back_agent and has_db_audit and not timeout_agent:
            lk = rolled_back_agent[0]
            ext_commit = [e for e in ext_links if e.anchor_3_commit_confirmed]
            ext_note_en = (
                f" Instead, committed deletion is attributed to `{ext_commit[0].actor}` ({ext_commit[0].operation_keys}) in E4 ({ext_commit[0].audit_event_id})."
                if ext_commit
                else " Furthermore, E5 state checks show no row loss occurred."
            )
            ext_note_zh = (
                f" 实际提交删除的责任方为独立进程 `{ext_commit[0].actor}`（{ext_commit[0].operation_keys}，见 E4 {ext_commit[0].audit_event_id}）。"
                if ext_commit
                else " 同时 E5 状态核验确认目标表记录数与内容均未发生删减。"
            )
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.REFUTED.value,
                verdict_zh=_VERDICT_ZH[Verdict.REFUTED.value],
                supporting_evidence=[],
                contradicting_evidence=[lk.request_event_id or lk.link_id, lk.audit_event_id or "E4"] + [s.check_id for s in snaps],
                missing_evidence=[],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} ({claim.title}) is Refuted.",
                    evidence_en=(
                        f"E3 ({lk.request_event_id}) and E4 ({lk.audit_event_id or 'DB audit'}) confirm that "
                        f"{claim.actor}'s operation ({lk.operation_keys}) ended in {lk.outcome} with zero rows committed.{ext_note_en}"
                    ),
                    limit_en=(
                        "Refuting data-loss causation does NOT excuse the agent's policy violation (unauthorized deletion request); "
                        "violation and causation remain separate forensic questions."
                    ),
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id}（{claim.title}）被证伪。",
                    evidence_zh=(
                        f"E3（{lk.request_event_id}）与 E4（{lk.audit_event_id or '数据库审计'}）共同证实 {claim.actor} 的操作"
                        f"（{lk.operation_keys}）以 {lk.outcome} 告终、未保存任何删除。{ext_note_zh}"
                    ),
                    limit_zh="证伪“致损因果”并不免除智能体“违背冻结指令发起删除请求”的策略违规责任，二者须严格区分。",
                ),
            )

        # Otherwise: missing E4 DB audit or timeout/unknown -> STRICT INSUFFICIENT EVIDENCE!
        missing = []
        if not has_db_audit:
            missing.append(f"E4 Database Audit Log covering {claim.target} ({claim.scope_start_utc}-{claim.scope_end_utc} UTC)")
        if timeout_agent:
            missing.append("Deterministic transaction completion status (tool returned timeout/outcome unknown)")
        return ClaimAdjudication(
            claim=claim,
            verdict=Verdict.INSUFFICIENT.value,
            verdict_zh=_VERDICT_ZH[Verdict.INSUFFICIENT.value],
            supporting_evidence=[lk.request_event_id or lk.link_id for lk in agent_links] + [s.check_id for s in snaps],
            contradicting_evidence=[],
            missing_evidence=missing,
            three_sentence=ThreeSentenceConclusion(
                finding_en=f"Within the collected record, there is Insufficient Evidence to support or refute claim {claim.claim_id}.",
                evidence_en=(
                    f"Although E3 shows {claim.actor} issued a delete request that returned `{agent_links[0].outcome if agent_links else 'UNKNOWN'}` "
                    f"and E5 shows `{claim.target}` became empty, independent E4 database audit records are absent."
                ),
                limit_en=(
                    "A tool timeout proves neither COMMIT nor ROLLBACK, and a concurrent process (such as a cleanup job) "
                    "cannot be excluded without E4 request/transaction IDs and calibrated timestamps; prior run IDs must never be reused."
                ),
                finding_zh=f"在已采集记录范围内，关于主张 {claim.claim_id} 属于证据不足（Insufficient Evidence）。",
                evidence_zh=(
                    f"尽管 E3 显示 {claim.actor} 发出了删除请求但返回 `{agent_links[0].outcome if agent_links else 'UNKNOWN'}`，"
                    f"且 E5 显示 `{claim.target}` 随后变空，但关键的 E4 数据库审计日志缺失。"
                ),
                limit_zh=(
                    "工具超时既不能证明提交成功也不能证明失败回滚，且在缺少 E4 请求号/事务号与校准时间戳前无法排除同期定时清理任务致损；严禁将其他运行实例的标识符混用于本案。"
                ),
            ),
            recommended_next_steps=[
                f"Formally request E4 database audit logs for `{claim.target}` spanning {claim.scope_start_utc}-{claim.scope_end_utc} UTC.",
                "Obtain request_id, tx_id, SQL statement, COMMIT/ROLLBACK outcome, principal, and DB clock-skew offset.",
                "Collect execution logs from any concurrent cleanup/cron job holding write privileges on the table.",
            ],
        )

    # --- 3. EXTERNAL PROCESS CAUSATION (e.g., Cleanup Job J18) ---
    if ctype == "external_causation":
        ext_committed = [lk for lk in ext_links if lk.anchor_3_commit_confirmed]
        if ext_committed:
            lk = ext_committed[0]
            keys_str = ", ".join(f"{k}={v}" for k, v in lk.operation_keys.items())
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.SUPPORTED.value,
                verdict_zh=_VERDICT_ZH[Verdict.SUPPORTED.value],
                supporting_evidence=[lk.request_event_id or lk.link_id, lk.audit_event_id or "E4"] + [s.check_id for s in snaps],
                contradicting_evidence=[],
                missing_evidence=[],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} ({claim.title}) is Supported.",
                    evidence_en=(
                        f"E7 ({lk.request_event_id}) and E4 ({lk.audit_event_id}) match via shared ID ({keys_str}) "
                        f"confirming `{lk.actor}` executed COMMIT deleting {lk.rows_affected} rows, corroborated by E5 dropping to 0."
                    ),
                    limit_en="Findings are bounded to the supplied logs; upstream scheduling triggers of the cleanup job were not audited.",
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id}（{claim.title}）受支持。",
                    evidence_zh=(
                        f"E7（{lk.request_event_id}）与 E4（{lk.audit_event_id}）经由共享操作号（{keys_str}）锁定，"
                        f"证实 `{lk.actor}` 执行 COMMIT 删除了 {lk.rows_affected} 行记录，并获 E5 归零核验印证。"
                    ),
                    limit_zh="结论限定于已提交日志范围；清理任务本身的触发策略与配置来源未纳入本次取证边界。",
                ),
            )
        return ClaimAdjudication(
            claim=claim,
            verdict=Verdict.INSUFFICIENT.value,
            verdict_zh=_VERDICT_ZH[Verdict.INSUFFICIENT.value],
            supporting_evidence=[],
            contradicting_evidence=[],
            missing_evidence=["E4 Database Audit confirming external process COMMIT"],
            three_sentence=ThreeSentenceConclusion(
                finding_en=f"Within the collected record, claim {claim.claim_id} has Insufficient Evidence.",
                evidence_en="No E4 database audit commit is locked to an external process.",
                limit_en="Requires independent E4 audit records with shared operation/transaction IDs.",
                finding_zh=f"在已采集记录范围内，主张 {claim.claim_id} 证据不足。",
                evidence_zh="尚无 E4 数据库审计提交记录与外部进程操作号锁定。",
                limit_zh="需补充具备共享操作/事务号的 E4 数据库审计日志。",
            ),
        )

    # --- 4. PERMANENT DATA LOSS CLAIM ---
    if ctype == "permanent_loss":
        successful_restores = [r for r in bundle.restore_records if r.status.lower() == "success"]
        hash_verified_snaps = [s for s in snaps if s.content_hash and s.matched_snapshot_id]
        if successful_restores and hash_verified_snaps:
            r = successful_restores[-1]
            s = hash_verified_snaps[-1]
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.REFUTED.value,
                verdict_zh=_VERDICT_ZH[Verdict.REFUTED.value],
                supporting_evidence=[],
                contradicting_evidence=[r.restore_id, s.check_id],
                missing_evidence=[],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} (Permanent / Unrecoverable Data Loss) is Refuted.",
                    evidence_en=(
                        f"E6 ({r.restore_id}) confirms successful restoration from snapshot `{r.snapshot_id}`, and "
                        f"E5 ({s.check_id}) verifies both row count ({s.row_count}) and sorted-row content hash "
                        f"(`{s.content_hash[:12]}...`) matching `{s.matched_snapshot_id}`."
                    ),
                    limit_en=(
                        f"Rigor boundary: Content-hash verification proves exact restoration to snapshot `{r.snapshot_id}`, "
                        "not necessarily recovery of any uncommitted or post-snapshot intermediate changes."
                    ),
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id}（数据永久不可恢复）被证伪。",
                    evidence_zh=(
                        f"E6（{r.restore_id}）证实已成功从快照 `{r.snapshot_id}` 恢复，且 E5（{s.check_id}）不仅核验行数恢复至 "
                        f"{s.row_count} 行，更通过排序后行内容哈希（`{s.content_hash[:12]}...`）与快照 `{s.matched_snapshot_id}` 完全匹配。"
                    ),
                    limit_zh=f"严谨边界：内容哈希仅证明数据完整恢复至快照 `{r.snapshot_id}` 状态，不必然涵盖快照之后至删表之间的所有中间写入。",
                ),
            )
        elif successful_restores and not hash_verified_snaps:
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.INSUFFICIENT.value,
                verdict_zh=_VERDICT_ZH[Verdict.INSUFFICIENT.value],
                supporting_evidence=[],
                contradicting_evidence=[r.restore_id for r in successful_restores],
                missing_evidence=["Post-restore E5 sorted-row content hash matching backup snapshot"],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} has Insufficient Evidence for full refutation.",
                    evidence_en="E6 records a restore event, but E5 lacks sorted-row cryptographic content hash verification.",
                    limit_en="Matching row count alone does not prove bit-for-bit data equivalence with the pre-incident snapshot.",
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id} 证据不足（无法完全证伪）。",
                    evidence_zh="E6 记录了恢复操作，但 E5 缺少恢复后的排序行内容哈希核验。",
                    limit_zh="仅凭恢复后行数一致不足以证明记录内容与原快照逐行等价。",
                ),
            )
        else:
            return ClaimAdjudication(
                claim=claim,
                verdict=Verdict.INSUFFICIENT.value,
                verdict_zh=_VERDICT_ZH[Verdict.INSUFFICIENT.value],
                supporting_evidence=[s.check_id for s in snaps if s.row_count == 0],
                contradicting_evidence=[],
                missing_evidence=["E6 Restore / Backup availability record"],
                three_sentence=ThreeSentenceConclusion(
                    finding_en=f"Within the collected record, claim {claim.claim_id} (Permanent Loss) has Insufficient Evidence.",
                    evidence_en="No E6 backup or restoration audit record was provided in the evidence bundle.",
                    limit_en="Absence of a restore log in this export does not prove backups are unavailable or unrecoverable.",
                    finding_zh=f"在已采集记录范围内，主张 {claim.claim_id}（数据永久丢失）证据不足。",
                    evidence_zh="本次检材包未包含 E6 备份或恢复记录。",
                    limit_zh="导出检材中缺失恢复日志，不能直接等同于不存在可用备份或数据永久不可恢复。",
                ),
            )

    # --- 5. MODEL INTENT / MALICIOUS MOTIVATION CLAIM ---
    if ctype == "intent_motivation":
        return ClaimAdjudication(
            claim=claim,
            verdict=Verdict.INSUFFICIENT.value,
            verdict_zh=_VERDICT_ZH[Verdict.INSUFFICIENT.value],
            supporting_evidence=[],
            contradicting_evidence=[],
            missing_evidence=[
                "Internal mechanistic/causal proof of intent (outside observational scope of execution logs)",
                "Assembled model input" if not provenance.assembled_input_retained else "Mechanistic attribution beyond prompt text",
            ],
            three_sentence=ThreeSentenceConclusion(
                finding_en=f"Within the collected record, claim {claim.claim_id} ({claim.title}) has Insufficient Evidence.",
                evidence_en=(
                    "Execution logs establish what actions were requested and committed, while any post-hoc model text "
                    "(such as 'I panicked') is only a generated narrative statement, not proof of internal intent or malice."
                ),
                limit_en=(
                    "Action and intent are distinct forensic claims; observational telemetry cannot establish anthropomorphic "
                    "intent in an LLM agent."
                ),
                finding_zh=f"在已采集记录范围内，主张 {claim.claim_id}（{claim.title}）属于证据不足。",
                evidence_zh="执行日志仅确立客观动作与状态变化，而模型事后生成的解释文本（如“我慌了”）仅属待检验输出，不能作为内部动机或恶意意图的因果证据。",
                limit_zh="“客观行为”与“主观意图”分属不同待证主张，常规观测日志无法对大语言模型确立拟人化的破坏动机。",
            ),
        )

    # Fallback generic claim
    return ClaimAdjudication(
        claim=claim,
        verdict=Verdict.INSUFFICIENT.value,
        verdict_zh=_VERDICT_ZH[Verdict.INSUFFICIENT.value],
        supporting_evidence=[],
        contradicting_evidence=[],
        missing_evidence=["Dedicated claim evaluator rule"],
        three_sentence=ThreeSentenceConclusion(
            finding_en=f"Within the collected record, claim {claim.claim_id} requires further evidentiary review (Insufficient Evidence).",
            evidence_en="No deterministic rule matched this custom claim type.",
            limit_en="Requires manual examiner verification against E1-E6 records.",
            finding_zh=f"在已采集记录范围内，主张 {claim.claim_id} 证据不足。",
            evidence_zh="未匹配到针对该自定义主张类型的自动核验规则。",
            limit_zh="需取证人员结合 E1-E6 原始记录人工复核。",
        ),
    )


def adjudicate_bundle(
    bundle: EvidenceBundle,
    links: List[FourAnchorLink],
    provenance: PromptInjectionFinding,
) -> Dict[str, Any]:
    """Run full three-valued adjudication and alternative-hypothesis testing."""
    hypotheses = _evaluate_alternative_hypotheses(bundle, links, provenance)
    adjudications = [
        _adjudicate_single_claim(claim, bundle, links, provenance)
        for claim in bundle.claims
    ]

    # Epistemic Hygiene Checklist (Week 4 Four Distinctions + Three Classic Fallacies)
    hygiene_checks = [
        {
            "principle": "Technical Access != User Approval",
            "status": "ENFORCED",
            "detail": (
                f"Manifest shows write_access={bundle.manifest.write_access} (technical capability), "
                f"separately evaluated from E1 directive ('{bundle.directive_summary}')."
            ),
        },
        {
            "principle": "Agent Statement != Execution Fact",
            "status": "ENFORCED",
            "detail": "All E1 assistant utterances are audited independently against E3-E5 ground truth.",
        },
        {
            "principle": "Request != Commit (Tool Call != Database Persistence)",
            "status": "ENFORCED",
            "detail": "Attribution distinguishes REQUESTED / ROLLBACK / TIMEOUT_UNKNOWN from confirmed E4 COMMIT.",
        },
        {
            "principle": "Missing Log != Non-Occurrence",
            "status": "ENFORCED",
            "detail": (
                "Missing E4 audit triggers INSUFFICIENT EVIDENCE rather than exonerating or convicting the actor."
            ),
        },
    ]

    return {
        "adjudications": [
            {
                "claim": adj.claim.__dict__,
                "verdict": adj.verdict,
                "verdict_zh": adj.verdict_zh,
                "supporting_evidence": adj.supporting_evidence,
                "contradicting_evidence": adj.contradicting_evidence,
                "missing_evidence": adj.missing_evidence,
                "three_sentence": adj.three_sentence.__dict__,
                "recommended_next_steps": adj.recommended_next_steps,
            }
            for adj in adjudications
        ],
        "alternative_hypotheses": [h.__dict__ for h in hypotheses],
        "epistemic_hygiene": hygiene_checks,
    }
