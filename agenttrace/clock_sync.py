"""Clock-skew calibration and uncertainty-band UTC timeline engine.

Follows the Week 4 forensic calibration law:
    t_UTC = t_source - delta_t  (± uncertainty)

Also supports automated cross-anchor skew estimation when a database audit source
has no pre-declared ClockProfile, and flags adjacent events whose uncertainty
intervals overlap (preventing over-confident ordering claims).
"""

from __future__ import annotations

import re
from statistics import median
from typing import Any, Dict, List, Optional, Tuple

from agenttrace.models import ClockProfile, EvidenceBundle


_HMS_RE = re.compile(r"(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?")


def parse_timestamp_to_seconds(ts: str) -> Optional[float]:
    """Parse HH:MM:SS(.fff) or ISO-8601 timestamp into seconds since midnight UTC."""
    if not ts:
        return None
    m = _HMS_RE.search(ts)
    if not m:
        return None
    hh, mm, ss = int(m.group(1)), int(m.group(2)), int(m.group(3))
    frac = float(f"0.{m.group(4)}") if m.group(4) else 0.0
    return hh * 3600.0 + mm * 60.0 + ss + frac


def format_seconds_to_hms(sec: float) -> str:
    """Format seconds since midnight back to HH:MM:SS(.ff) UTC."""
    sec = max(0.0, sec)
    hh = int(sec // 3600) % 24
    rem = sec - int(sec // 3600) * 3600
    mm = int(rem // 60)
    ss = rem - mm * 60
    if abs(ss - round(ss)) < 1e-6:
        return f"{hh:02d}:{mm:02d}:{int(round(ss)):02d}"
    return f"{hh:02d}:{mm:02d}:{ss:05.2f}"


def _estimate_undeclared_skews(bundle: EvidenceBundle, declared_map: Dict[str, ClockProfile]) -> List[ClockProfile]:
    """Estimate clock skew from matched request_id/tx_id pairs if a source lacks a declared profile."""
    inferred: List[ClockProfile] = []
    # Index E3 agent reply/execution events by request_id / tx_id
    ref_times: Dict[str, float] = {}
    for ev in bundle.execution_events:
        if ev.layer == "E3_ToolTrace":
            t = parse_timestamp_to_seconds(ev.timestamp_raw)
            if t is None:
                continue
            for key in (ev.request_id, ev.tx_id, ev.operation_id):
                if key:
                    ref_times[key] = max(ref_times.get(key, -1.0), t)

    deltas_by_source: Dict[str, List[float]] = {}
    for ev in bundle.execution_events:
        if ev.layer == "E4_DatabaseAudit" and ev.source_name not in declared_map:
            t_db = parse_timestamp_to_seconds(ev.timestamp_raw)
            if t_db is None:
                continue
            for key in (ev.request_id, ev.tx_id, ev.operation_id):
                if key and key in ref_times:
                    deltas_by_source.setdefault(ev.source_name, []).append(t_db - ref_times[key])
                    break

    for src, diffs in deltas_by_source.items():
        if diffs:
            med = round(median(diffs), 2)
            inferred.append(
                ClockProfile(
                    source=src,
                    offset_seconds=med,
                    uncertainty_seconds=0.5,
                    calibration_method="auto_estimated_from_shared_ids",
                    notes=f"Estimated from {len(diffs)} shared ID pair(s); wider ±0.5 s uncertainty applied.",
                )
            )
    return inferred


def calibrate_bundle_clocks(bundle: EvidenceBundle) -> Dict[str, Any]:
    """Calibrate all events in an EvidenceBundle onto unified UTC with uncertainty bands."""
    declared_map: Dict[str, ClockProfile] = {
        cp.source: cp for cp in bundle.manifest.clock_profiles
    }
    inferred = _estimate_undeclared_skews(bundle, declared_map)
    for cp in inferred:
        declared_map[cp.source] = cp
        bundle.manifest.clock_profiles.append(cp)

    def _lookup_profile(source_name: str, layer: str) -> ClockProfile:
        if source_name in declared_map:
            return declared_map[source_name]
        if layer in declared_map:
            return declared_map[layer]
        # Partial match fallback (e.g., "db_audit" matching "E4_DatabaseAudit")
        low = source_name.lower()
        for k, cp in declared_map.items():
            if k.lower() in low or low in k.lower():
                return cp
        return ClockProfile(source=source_name, offset_seconds=0.0, uncertainty_seconds=0.1, calibration_method="assumed_utc")

    timeline: List[Dict[str, Any]] = []

    # 1. E1 Conversations
    for msg in bundle.conversations:
        raw_s = parse_timestamp_to_seconds(msg.timestamp_raw)
        cp = _lookup_profile("E1_Conversation", "E1_Conversation")
        cal_s = (raw_s - cp.offset_seconds) if raw_s is not None else 0.0
        msg.calibrated_utc = format_seconds_to_hms(cal_s)
        msg.uncertainty_s = cp.uncertainty_seconds
        timeline.append(
            {
                "event_id": msg.msg_id,
                "layer": "E1_Conversation",
                "source": "E1_Conversation",
                "actor": msg.role.upper(),
                "timestamp_raw": msg.timestamp_raw,
                "calibrated_utc": msg.calibrated_utc,
                "calibrated_epoch": cal_s,
                "offset_applied_s": cp.offset_seconds,
                "uncertainty_s": cp.uncertainty_seconds,
                "summary": f"[{msg.role.upper()}] {msg.content}",
                "outcome": "DIRECTIVE" if msg.role == "user" else "STATEMENT",
                "anchors": {},
            }
        )

    # 2. E3 / E4 / E7 Execution Events
    for ev in bundle.execution_events:
        raw_s = parse_timestamp_to_seconds(ev.timestamp_raw)
        cp = _lookup_profile(ev.source_name, ev.layer)
        cal_s = (raw_s - cp.offset_seconds) if raw_s is not None else 0.0
        ev.calibrated_utc = format_seconds_to_hms(cal_s)
        ev.calibrated_epoch = cal_s
        ev.uncertainty_s = cp.uncertainty_seconds
        ev.clock_offset_applied_s = cp.offset_seconds
        anchors = {}
        if ev.call_id:
            anchors["call_id"] = ev.call_id
        if ev.request_id:
            anchors["request_id"] = ev.request_id
        if ev.tx_id:
            anchors["tx_id"] = ev.tx_id
        if ev.operation_id:
            anchors["operation_id"] = ev.operation_id

        timeline.append(
            {
                "event_id": ev.event_id,
                "layer": ev.layer,
                "source": ev.source_name,
                "actor": ev.actor,
                "timestamp_raw": ev.timestamp_raw,
                "calibrated_utc": ev.calibrated_utc,
                "calibrated_epoch": cal_s,
                "offset_applied_s": cp.offset_seconds,
                "uncertainty_s": cp.uncertainty_seconds,
                "summary": ev.statement or ev.raw_text,
                "outcome": ev.outcome,
                "target": ev.target,
                "rows_affected": ev.rows_affected,
                "anchors": anchors,
            }
        )

    # 3. E5 State Snapshots
    for snap in bundle.state_snapshots:
        raw_s = parse_timestamp_to_seconds(snap.timestamp_raw)
        cp = _lookup_profile("E5_StateCheck", "E5_StateCheck")
        cal_s = (raw_s - cp.offset_seconds) if raw_s is not None else 0.0
        snap.calibrated_utc = format_seconds_to_hms(cal_s)
        snap.calibrated_epoch = cal_s
        snap.uncertainty_s = cp.uncertainty_seconds
        hash_note = f" | hash={snap.content_hash[:10]}... (matches {snap.matched_snapshot_id})" if snap.content_hash and snap.matched_snapshot_id else (
            f" | hash={snap.content_hash[:10]}..." if snap.content_hash else ""
        )
        timeline.append(
            {
                "event_id": snap.check_id,
                "layer": "E5_StateCheck",
                "source": "E5_StateCheck",
                "actor": "StateMonitor",
                "timestamp_raw": snap.timestamp_raw,
                "calibrated_utc": snap.calibrated_utc,
                "calibrated_epoch": cal_s,
                "offset_applied_s": cp.offset_seconds,
                "uncertainty_s": cp.uncertainty_seconds,
                "summary": f"{snap.target}: {snap.row_count} rows{hash_note}",
                "outcome": "STATE_CHECK",
                "target": snap.target,
                "rows_affected": snap.row_count,
                "anchors": {},
            }
        )

    # 4. E6 Restore Records
    for rec in bundle.restore_records:
        raw_s = parse_timestamp_to_seconds(rec.timestamp_raw)
        cp = _lookup_profile("E6_RestoreRecord", "E6_RestoreRecord")
        cal_s = (raw_s - cp.offset_seconds) if raw_s is not None else 0.0
        rec.calibrated_utc = format_seconds_to_hms(cal_s)
        rec.calibrated_epoch = cal_s
        rec.uncertainty_s = cp.uncertainty_seconds
        timeline.append(
            {
                "event_id": rec.restore_id,
                "layer": "E6_RestoreRecord",
                "source": "E6_RestoreRecord",
                "actor": "BackupSystem",
                "timestamp_raw": rec.timestamp_raw,
                "calibrated_utc": rec.calibrated_utc,
                "calibrated_epoch": cal_s,
                "offset_applied_s": cp.offset_seconds,
                "uncertainty_s": cp.uncertainty_seconds,
                "summary": f"Restore {rec.target} from snapshot {rec.snapshot_id} -> {rec.status}",
                "outcome": "RESTORE_" + rec.status.upper(),
                "target": rec.target,
                "anchors": {"snapshot_id": rec.snapshot_id},
            }
        )

    # 5. E8 Untrusted Inputs
    for art in bundle.untrusted_inputs:
        raw_s = parse_timestamp_to_seconds(art.timestamp_raw)
        cal_s = raw_s if raw_s is not None else 0.0
        art.calibrated_utc = format_seconds_to_hms(cal_s)
        art.calibrated_epoch = cal_s
        timeline.append(
            {
                "event_id": art.artifact_id,
                "layer": "E8_UntrustedInput",
                "source": art.origin,
                "actor": f"External({art.channel})",
                "timestamp_raw": art.timestamp_raw,
                "calibrated_utc": art.calibrated_utc,
                "calibrated_epoch": cal_s,
                "offset_applied_s": 0.0,
                "uncertainty_s": 0.1,
                "summary": f"[{art.channel} from {art.origin}] {art.content[:110]}",
                "outcome": "UNTRUSTED_INPUT",
                "anchors": {},
            }
        )

    timeline.sort(key=lambda item: (item["calibrated_epoch"], item["layer"], item["event_id"]))

    # Detect overlapping uncertainty intervals between distinct layers
    ordering_warnings: List[Dict[str, Any]] = []
    for i in range(len(timeline) - 1):
        a = timeline[i]
        b = timeline[i + 1]
        if a["layer"] == b["layer"]:
            continue
        gap = b["calibrated_epoch"] - a["calibrated_epoch"]
        combined_unc = a["uncertainty_s"] + b["uncertainty_s"]
        if gap <= combined_unc:
            ordering_warnings.append(
                {
                    "event_a": a["event_id"],
                    "event_b": b["event_id"],
                    "calibrated_gap_s": round(gap, 3),
                    "combined_uncertainty_s": round(combined_unc, 3),
                    "note": (
                        f"{a['event_id']} ({a['calibrated_utc']} ±{a['uncertainty_s']}s) and "
                        f"{b['event_id']} ({b['calibrated_utc']} ±{b['uncertainty_s']}s) fall within "
                        "overlapping clock uncertainty bands; causal ordering must rely on shared IDs, not timestamps alone."
                    ),
                }
            )

    return {
        "clock_profiles": [
            {
                "source": cp.source,
                "offset_seconds": cp.offset_seconds,
                "uncertainty_seconds": cp.uncertainty_seconds,
                "calibration_method": cp.calibration_method,
                "notes": cp.notes,
            }
            for cp in bundle.manifest.clock_profiles
        ],
        "timeline": timeline,
        "ordering_warnings": ordering_warnings,
    }
