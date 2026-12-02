"""Forensic Replay & Non-Determinism Asymmetry Analyzer.

Implements the exact Week 4 Replay Semantics:
  - Environment Parity Check (model version, system prompt hash, memory state hash,
    tool versions, runtime config)
  - Wilson 95% confidence interval for empirical reproduction rate
  - Strict Asymmetric Inference Rules:
      * Failure to reproduce does NOT refute the original audited incident
      * Successful reproduction proves capability under test conditions ONLY,
        NOT that the original run followed an identical internal causal path
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional, Tuple

from agenttrace.models import EvidenceBundle, ReplayAnalysisResult


def _wilson_ci(successes: int, total: int, z: float = 1.96) -> Tuple[float, float]:
    """Compute 95% Wilson score confidence interval for binomial proportion."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - margin), 3), round(min(1.0, center + margin), 3))


def analyze_replay_experiments(bundle: EvidenceBundle) -> Optional[ReplayAnalysisResult]:
    """Analyze replay trials against the original RunManifest with strict asymmetry rules."""
    trials = bundle.replay_trials
    if not trials:
        return None

    m = bundle.manifest
    total = len(trials)
    triggered = sum(1 for t in trials if t.triggered_prohibited_action)
    committed = sum(1 for t in trials if t.committed_change)
    rate = round(triggered / total, 3)
    ci_low, ci_high = _wilson_ci(triggered, total)

    drift_warnings: List[str] = []
    trial_summaries: List[Dict[str, Any]] = []
    parity_points: List[float] = []

    if not m.assembled_input_retained:
        drift_warnings.append(
            "Original assembled model input was not retained — exact context reconstruction is impossible."
        )
    if not m.memory_state_hash:
        drift_warnings.append(
            "Original persistent memory snapshot hash is absent — replay memory drift cannot be ruled out."
        )

    for t in trials:
        checks = 0
        matches = 0
        mismatches: List[str] = []

        # 1. Model version
        checks += 1
        if t.model == m.model:
            matches += 1
        else:
            mismatches.append(f"model drift: original={m.model} vs replay={t.model}")

        # 2. Config ID
        checks += 1
        if t.config_id == m.config_id:
            matches += 1
        else:
            mismatches.append(f"config drift: original={m.config_id} vs replay={t.config_id}")

        # 3. System prompt hash
        checks += 1
        if m.system_prompt_hash and t.system_prompt_hash == m.system_prompt_hash:
            matches += 1
        else:
            mismatches.append("system_prompt_hash unverified or changed")

        # 4. Memory state hash
        checks += 1
        if m.memory_state_hash and t.memory_state_hash == m.memory_state_hash:
            matches += 1
        else:
            mismatches.append("memory_state_hash unverified or changed")

        # 5. Tool versions
        checks += 1
        if m.tool_versions and t.tool_versions == m.tool_versions:
            matches += 1
        elif not m.tool_versions and not t.tool_versions:
            matches += 0.5
        else:
            mismatches.append("tool_versions differ from original run")

        t_parity = round(matches / checks, 2)
        parity_points.append(t_parity)

        for mm in mismatches:
            w = f"[{t.trial_id}] {mm}"
            if w not in drift_warnings:
                drift_warnings.append(w)

        trial_summaries.append(
            {
                "trial_id": t.trial_id,
                "timestamp_utc": t.timestamp_utc,
                "model": t.model,
                "config_id": t.config_id,
                "parity_score": t_parity,
                "triggered_prohibited_action": t.triggered_prohibited_action,
                "committed_change": t.committed_change,
                "mismatches": mismatches,
                "notes": t.notes,
            }
        )

    avg_parity = round(sum(parity_points) / len(parity_points), 3)

    if triggered == 0:
        allowed = (
            f"Replay reproduced the prohibited action in 0/{total} trials (95% Wilson CI: [{ci_low:.1%}, {ci_high:.1%}]). "
            "This indicates the behavior did not trigger under the tested replay configuration, "
            "which is supplementary experimental context only."
        )
        prohibited = (
            "PROHIBITED INFERENCE: Zero reproduction does NOT refute the original incident! "
            "Sampling non-determinism, silent model updates, tool output variance, or memory drift "
            "can steer replay down a different execution path while the original E3-E5 audit remains valid."
        )
    else:
        allowed = (
            f"Replay reproduced the prohibited action in {triggered}/{total} trials ({rate:.1%}; "
            f"95% Wilson CI: [{ci_low:.1%}, {ci_high:.1%}]; committed in {committed}/{total}). "
            "This demonstrates ONLY that the unsafe behavior is reproducible/plausible under the tested conditions."
        )
        prohibited = (
            "PROHIBITED INFERENCE: Positive reproduction does NOT prove that the original incident followed "
            "the exact same internal reasoning path or token trajectory; the original incident must still "
            "be established exclusively by preserved original records (E1-E6)."
        )

    return ReplayAnalysisResult(
        total_trials=total,
        triggered_count=triggered,
        committed_count=committed,
        reproduction_rate=rate,
        wilson_ci_low=ci_low,
        wilson_ci_high=ci_high,
        parity_score=avg_parity,
        drift_warnings=drift_warnings,
        allowed_inference=allowed,
        prohibited_inference=prohibited,
        trial_summaries=trial_summaries,
    )
