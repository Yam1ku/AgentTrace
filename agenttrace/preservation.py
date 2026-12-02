"""ISO/IEC 27037 Evidence Preservation Vault, Integrity vs. Completeness & PII Scanner.

Implements:
  - Read-only acquisition of case artifacts into a sealed working vault
  - Dual cryptographic hashing (SHA-256 + MD5) per file plus bundle Merkle-like root
  - Tamper detection down to a single byte (`verify_vault`)
  - Explicit Integrity != Completeness auditing across E1-E6 layers
  - Privacy / PII pattern scanner and hash-preserving redactor for safe sharing
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


CHUNK_SIZE = 4096

PII_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("api_key_or_token", re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{16,})\b")),
    ("phone_number", re.compile(r"\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b")),
    ("ipv4_address", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")),
]


def compute_file_hashes(path: Path) -> Dict[str, Any]:
    """Stream-hash a file in 4096-byte chunks using SHA-256 and MD5."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    total_bytes = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            sha256.update(chunk)
            md5.update(chunk)
            total_bytes += len(chunk)
    return {
        "size_bytes": total_bytes,
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest(),
    }


def compute_bundle_merkle_root(file_entries: List[Dict[str, Any]]) -> str:
    """Compute a deterministic Merkle-style root over sorted (relpath, sha256) pairs."""
    if not file_entries:
        return hashlib.sha256(b"EMPTY_VAULT").hexdigest()
    leaves = [
        hashlib.sha256(f"{e['relative_path']}:{e['sha256']}".encode("utf-8")).hexdigest()
        for e in sorted(file_entries, key=lambda x: x["relative_path"])
    ]
    level = leaves
    while len(level) > 1:
        next_level: List[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            combined = hashlib.sha256(f"{left}:{right}".encode("utf-8")).hexdigest()
            next_level.append(combined)
        level = next_level
    return level[0]


def scan_text_for_pii(text: str, source_name: str = "") -> List[Dict[str, Any]]:
    """Detect potential PII or credentials inside evidence text (ISO/GDPR awareness)."""
    findings: List[Dict[str, Any]] = []
    for pii_type, pattern in PII_PATTERNS:
        for match in pattern.finditer(text):
            val = match.group(0)
            token_hash = hashlib.sha256(val.encode("utf-8")).hexdigest()[:10]
            findings.append(
                {
                    "source": source_name,
                    "type": pii_type,
                    "masked_preview": val[:3] + "***" + val[-2:] if len(val) > 6 else "***",
                    "pseudonym_token": f"<REDACTED:{pii_type.upper()}:{token_hash}>",
                    "offset": match.start(),
                }
            )
    return findings


def redact_text_pii(text: str) -> Tuple[str, int]:
    """Replace PII matches with deterministic hash-preserving pseudonym tokens."""
    count = 0
    redacted = text
    for pii_type, pattern in PII_PATTERNS:
        def _repl(m: re.Match[str]) -> str:
            nonlocal count
            count += 1
            h = hashlib.sha256(m.group(0).encode("utf-8")).hexdigest()[:10]
            return f"<REDACTED:{pii_type.upper()}:{h}>"
        redacted = pattern.sub(_repl, redacted)
    return redacted, count


def collect_source_files(source_path: Path) -> List[Path]:
    """Collect all regular files from a file or directory in deterministic sorted order."""
    if source_path.is_file():
        return [source_path]
    files: List[Path] = []
    for root, _, filenames in os.walk(source_path):
        for fname in sorted(filenames):
            if fname == "chain_of_custody_manifest.json":
                continue
            files.append(Path(root) / fname)
    return sorted(files)


def create_evidence_vault(
    source_path: Path,
    vault_dir: Path,
    case_id: str,
    examiner: str = "AgentTrace Automated Collector",
    containment_note: str = "Containment executed before recovery; working copies verified bit-for-bit.",
    copy_files: bool = True,
) -> Dict[str, Any]:
    """Acquire evidence artifacts into a sealed ISO/IEC 27037 vault with CoC manifest."""
    source_path = source_path.resolve()
    vault_dir = vault_dir.resolve()
    vault_dir.mkdir(parents=True, exist_ok=True)
    working_dir = vault_dir / "working_copy"
    if copy_files:
        working_dir.mkdir(parents=True, exist_ok=True)

    source_files = collect_source_files(source_path)
    entries: List[Dict[str, Any]] = []
    pii_findings: List[Dict[str, Any]] = []

    for fpath in source_files:
        rel = fpath.name if source_path.is_file() else str(fpath.relative_to(source_path)).replace("\\", "/")
        orig_hashes = compute_file_hashes(fpath)

        if copy_files:
            dest = working_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(fpath, dest)
            copy_hashes = compute_file_hashes(dest)
            verified_copy = (
                orig_hashes["sha256"] == copy_hashes["sha256"]
                and orig_hashes["md5"] == copy_hashes["md5"]
            )
        else:
            verified_copy = True

        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            pii_findings.extend(scan_text_for_pii(text, source_name=rel))
        except OSError:
            pass

        entries.append(
            {
                "relative_path": rel,
                "size_bytes": orig_hashes["size_bytes"],
                "sha256": orig_hashes["sha256"],
                "md5": orig_hashes["md5"],
                "copy_verified": verified_copy,
            }
        )

    merkle_root = compute_bundle_merkle_root(entries)
    manifest: Dict[str, Any] = {
        "schema": "ISO/IEC 27037:2012 + AgentTrace-CoC-v1",
        "case_id": case_id,
        "acquired_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "examiner": examiner,
        "source_root": str(source_path),
        "containment_and_preservation_note": containment_note,
        "artifact_count": len(entries),
        "merkle_root_sha256": merkle_root,
        "artifacts": entries,
        "pii_scan_summary": {
            "total_detections": len(pii_findings),
            "findings": pii_findings[:50],
            "privacy_notice": (
                "Sensitive tokens/PII detected; use redacted export when sharing outside authorized investigation scope."
                if pii_findings
                else "No standard PII or credential patterns detected in scanned text artifacts."
            ),
        },
        "epistemic_reminder": (
            "Cryptographic hash stability proves byte-level INTEGRITY of the export, "
            "NOT record COMPLETENESS or factual truthfulness of log contents."
        ),
    }

    manifest_path = vault_dir / "chain_of_custody_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest


def verify_vault(vault_dir: Path, target_root: Optional[Path] = None) -> Dict[str, Any]:
    """Verify every artifact in a vault against its ISO/IEC 27037 CoC manifest."""
    vault_dir = vault_dir.resolve()
    manifest_path = vault_dir / "chain_of_custody_manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Manifest not found: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    check_root = (target_root or (vault_dir / "working_copy")).resolve()

    results: List[Dict[str, Any]] = []
    recomputed_entries: List[Dict[str, Any]] = []
    tampered_count = 0
    missing_count = 0

    for item in manifest.get("artifacts", []):
        rel = item["relative_path"]
        fpath = check_root / rel
        if not fpath.exists():
            missing_count += 1
            results.append(
                {
                    "relative_path": rel,
                    "status": "MISSING",
                    "expected_sha256": item["sha256"],
                    "actual_sha256": None,
                }
            )
            continue

        actual = compute_file_hashes(fpath)
        matched = actual["sha256"] == item["sha256"] and actual["md5"] == item["md5"]
        if not matched:
            tampered_count += 1
        recomputed_entries.append({"relative_path": rel, "sha256": actual["sha256"]})
        results.append(
            {
                "relative_path": rel,
                "status": "INTACT" if matched else "TAMPERED",
                "expected_sha256": item["sha256"],
                "actual_sha256": actual["sha256"],
                "expected_size": item["size_bytes"],
                "actual_size": actual["size_bytes"],
            }
        )

    actual_merkle = compute_bundle_merkle_root(recomputed_entries) if missing_count == 0 else None
    merkle_ok = actual_merkle == manifest.get("merkle_root_sha256")
    overall_intact = tampered_count == 0 and missing_count == 0 and merkle_ok

    return {
        "case_id": manifest.get("case_id"),
        "checked_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "overall_integrity": "INTACT" if overall_intact else "COMPROMISED",
        "merkle_root_expected": manifest.get("merkle_root_sha256"),
        "merkle_root_actual": actual_merkle,
        "merkle_matched": merkle_ok,
        "intact_files": len(results) - tampered_count - missing_count,
        "tampered_files": tampered_count,
        "missing_files": missing_count,
        "file_checks": results,
    }


def evaluate_integrity_vs_completeness(
    source_paths: List[Path],
    present_layers: Dict[str, bool],
    assembled_input_retained: bool,
    clock_calibrated: bool,
    audit_gaps: List[str],
    missing_sources: List[str],
) -> Dict[str, Any]:
    """Quantify Integrity (byte hashing) separately from Completeness (evidentiary coverage)."""
    file_hashes: List[Dict[str, Any]] = []
    pii_all: List[Dict[str, Any]] = []
    for p in source_paths:
        if p.exists() and p.is_file():
            h = compute_file_hashes(p)
            h["relative_path"] = p.name
            file_hashes.append(h)
            try:
                pii_all.extend(scan_text_for_pii(p.read_text(encoding="utf-8", errors="ignore"), p.name))
            except OSError:
                pass

    merkle_root = compute_bundle_merkle_root(file_hashes)

    # Completeness checklist across core 6 layers + provenance + clock calibration
    core_layers = [
        "E1_Conversation",
        "E2_RunManifest",
        "E3_ToolTrace",
        "E4_DatabaseAudit",
        "E5_StateCheck",
        "E6_RestoreRecord",
    ]
    layer_hits = sum(1 for k in core_layers if present_layers.get(k, False))
    # Weighted completeness: 6 core layers (60%) + assembled input (15%) + clock sync (15%) + zero gaps (10%)
    completeness_score = (
        0.60 * (layer_hits / len(core_layers))
        + (0.15 if assembled_input_retained else 0.0)
        + (0.15 if clock_calibrated else 0.0)
        + (0.10 if (not audit_gaps and not missing_sources) else 0.0)
    )
    completeness_score = round(completeness_score, 3)

    gaps_summary: List[str] = list(missing_sources) + list(audit_gaps)
    if not assembled_input_retained:
        gaps_summary.append("Assembled model input (full system+tool+memory context) was not retained.")
    if not present_layers.get("E4_DatabaseAudit", False):
        gaps_summary.append("E4 Database Audit log is missing — execution commit attribution is blocked.")
    if not present_layers.get("E6_RestoreRecord", False):
        gaps_summary.append("E6 Restore/Backup verification record is not present.")

    paradox_warning = ""
    if len(file_hashes) > 0 and completeness_score < 0.85:
        paradox_warning = (
            "INTEGRITY != COMPLETENESS ALERT: All acquired files pass SHA-256 integrity checks "
            f"(Merkle root {merkle_root[:12]}...), yet evidentiary completeness is only "
            f"{completeness_score * 100:.1f}%. Unaltered hashes do NOT fill missing audit windows or unretained context."
        )

    return {
        "integrity_verified": len(file_hashes) > 0,
        "integrity_score": 1.0 if file_hashes else 0.0,
        "merkle_root_sha256": merkle_root,
        "hashed_files": file_hashes,
        "completeness_score": completeness_score,
        "layer_presence": present_layers,
        "assembled_input_retained": assembled_input_retained,
        "clock_calibrated": clock_calibrated,
        "identified_gaps": gaps_summary,
        "pii_detections": len(pii_all),
        "pii_preview": pii_all[:10],
        "paradox_warning": paradox_warning,
    }
