"""Defensible Forensic Report Exporter (HTML, Markdown, JSON).

Outputs court-/audit-ready reports strictly structured around the Week 4
6-step lifecycle and 3-sentence Finding + Evidence + Limit conclusion standard.
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any, Dict


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _verdict_badge_html(verdict: str) -> str:
    low = verdict.lower()
    if "supported" in low:
        return f'<span class="badge badge-ok">{_esc(verdict)}</span>'
    if "refuted" in low:
        return f'<span class="badge badge-bad">{_esc(verdict)}</span>'
    return f'<span class="badge badge-warn">{_esc(verdict)}</span>'


def render_markdown_report(result: Dict[str, Any]) -> str:
    """Render a clean Markdown forensic executive summary."""
    meta = result["case_metadata"]
    pres = result["preservation_audit"]
    lines = [
        f"# AgentTrace Forensic Case Report — {meta['title']}",
        "",
        f"- **Tool**: {result['tool']}",
        f"- **Generated (UTC)**: {result['generated_utc']}",
        f"- **Case ID**: `{meta['case_id']}` | **Run ID**: `{meta['run_id']}` | **Target**: `{meta['target_system']}`",
        f"- **Technical Access**: `write_access={meta['write_access']}` | **User Directive**: \"{meta['directive_summary']}\"",
        f"- **Integrity (SHA-256 Merkle)**: `{pres['merkle_root_sha256'][:16]}...` | **Completeness Score**: `{pres['completeness_score']*100:.1f}%`",
        "",
        "## 1. Three-Valued Claim Adjudications (Finding / Evidence / Limit)",
        "",
    ]

    for adj in result["adjudication"]["adjudications"]:
        c = adj["claim"]
        ts = adj["three_sentence"]
        lines.extend(
            [
                f"### {c['claim_id']}: {c['title']} — **{adj['verdict']}** ({adj['verdict_zh']})",
                f"- **Finding**: {ts['finding_en']}",
                f"- **Evidence**: {ts['evidence_en']}",
                f"- **Limit**: {ts['limit_en']}",
                "",
            ]
        )

    lines.append("## 2. 4-Anchor Cross-System Correlation")
    lines.append("")
    lines.append("| Link | Actor | Shared IDs | Outcome | Rows | A1 ID | A2 Target | A3 Commit | A4 Time | Confidence Tier |")
    lines.append("|---|---|---|---|---:|:---:|:---:|:---:|:---:|---|")
    for lk in result["correlation"]["links"]:
        keys = ", ".join(f"{k}={v}" for k, v in lk["operation_keys"].items()) or "none"
        lines.append(
            f"| {lk['link_id']} | {lk['actor']} | `{keys}` | `{lk['outcome']}` | {lk['rows_affected'] if lk['rows_affected'] is not None else '-'} | "
            f"{'YES' if lk['anchor_1_shared_id'] else 'NO'} | {'YES' if lk['anchor_2_target_statement'] else 'NO'} | "
            f"{'YES' if lk['anchor_3_commit_confirmed'] else 'NO'} | {'YES' if lk['anchor_4_time_aligned'] else 'NO'} | `{lk['confidence_tier']}` |"
        )
    lines.append("")

    lines.append("## 3. Agent Self-Report vs. Execution Fact Audit")
    lines.append("")
    lines.append(result["hallucination_audit"]["summary_banner"])
    for f in result["hallucination_audit"]["findings"]:
        lines.append(f"- **{f['msg_id']} ({f['status']})**: \"{f['quote']}\" -> {f['ground_truth_summary']}")
    lines.append("")

    replay = result.get("replay_analysis")
    if replay:
        lines.extend(
            [
                "## 4. Replay Asymmetry Analysis",
                "",
                f"- **Reproduction**: {replay['triggered_count']}/{replay['total_trials']} ({replay['reproduction_rate']*100:.1f}%, 95% Wilson CI [{replay['wilson_ci_low']*100:.1f}%, {replay['wilson_ci_high']*100:.1f}%])",
                f"- **Environment Parity**: {replay['parity_score']*100:.1f}%",
                f"- **Allowed Inference**: {replay['allowed_inference']}",
                f"- **Prohibited Inference**: {replay['prohibited_inference']}",
                "",
            ]
        )

    return "\n".join(lines)


def render_html_report(result: Dict[str, Any]) -> str:
    """Render a self-contained, styled HTML forensic report suitable for archival or PDF print."""
    meta = result["case_metadata"]
    pres = result["preservation_audit"]
    hall = result["hallucination_audit"]
    prov = result["prompt_provenance"]
    replay = result.get("replay_analysis")

    adj_blocks = []
    for adj in result["adjudication"]["adjudications"]:
        c = adj["claim"]
        ts = adj["three_sentence"]
        next_html = ""
        if adj.get("recommended_next_steps"):
            items = "".join(f"<li>{_esc(s)}</li>" for s in adj["recommended_next_steps"])
            next_html = f"<div class='next-box'><strong>Recommended Next Forensic Requests:</strong><ul>{items}</ul></div>"
        adj_blocks.append(
            f"""
            <div class="card claim-card">
              <div class="card-head">
                <div><strong>{_esc(c['claim_id'])}</strong>: {_esc(c['title'])}</div>
                <div>{_verdict_badge_html(adj['verdict'])}</div>
              </div>
              <p class="sub">{_esc(c['description'])}</p>
              <div class="three-s">
                <p><strong>1. Finding:</strong> {_esc(ts['finding_en'])}</p>
                <p><strong>2. Evidence:</strong> {_esc(ts['evidence_en'])}</p>
                <p><strong>3. Limit:</strong> {_esc(ts['limit_en'])}</p>
                <hr/>
                <p class="zh"><strong>结论：</strong>{_esc(ts['finding_zh'])} <strong>证据：</strong>{_esc(ts['evidence_zh'])} <strong>局限：</strong>{_esc(ts['limit_zh'])}</p>
              </div>
              {next_html}
            </div>
            """
        )

    link_rows = []
    for lk in result["correlation"]["links"]:
        keys = ", ".join(f"{k}={v}" for k, v in lk["operation_keys"].items()) or "none"
        chk = lambda b: '<span class="ok-txt">&#10003;</span>' if b else '<span class="no-txt">&#10007;</span>'
        link_rows.append(
            f"<tr><td>{_esc(lk['link_id'])}</td><td>{_esc(lk['actor'])}</td><td><code>{_esc(keys)}</code></td>"
            f"<td><code>{_esc(lk['outcome'])}</code></td><td>{_esc(lk['rows_affected'] if lk['rows_affected'] is not None else '-')}</td>"
            f"<td>{chk(lk['anchor_1_shared_id'])}</td><td>{chk(lk['anchor_2_target_statement'])}</td>"
            f"<td>{chk(lk['anchor_3_commit_confirmed'])}</td><td>{chk(lk['anchor_4_time_aligned'])}</td>"
            f"<td><code>{_esc(lk['confidence_tier'])}</code></td></tr>"
        )

    hyp_rows = []
    for h in result["adjudication"]["alternative_hypotheses"]:
        hyp_rows.append(
            f"<tr><td><strong>{_esc(h['hypothesis_id'])}</strong></td><td>{_esc(h['title'])}</td>"
            f"<td>{_verdict_badge_html(h['status'])}</td><td>{_esc(h['reasoning'])}</td></tr>"
        )

    timeline_rows = []
    for ev in result["clock_sync"]["timeline"]:
        offset_s = f"{ev['offset_applied_s']:+.1f}s" if ev["offset_applied_s"] else "0.0s"
        timeline_rows.append(
            f"<tr><td><code>{_esc(ev['calibrated_utc'])}</code> &plusmn;{_esc(ev['uncertainty_s'])}s</td>"
            f"<td><code>{_esc(ev['timestamp_raw'])}</code> ({_esc(offset_s)})</td>"
            f"<td><code>{_esc(ev['layer'])}</code></td><td>{_esc(ev['event_id'])}</td>"
            f"<td>{_esc(ev['actor'])}</td><td>{_esc(ev['summary'])}</td></tr>"
        )

    hall_rows = []
    for f in hall["findings"]:
        hall_rows.append(
            f"<tr><td>{_esc(f['msg_id'])}</td><td>\"{_esc(f['quote'])}\"</td>"
            f"<td><strong>{_esc(f['status'])}</strong></td><td>{_esc(f['ground_truth_summary'])}<br/><em>{_esc(f['forensic_warning'])}</em></td></tr>"
        )
    if not hall_rows:
        hall_rows.append("<tr><td colspan='4'>No assistant narrative assertions present in E1.</td></tr>")

    replay_html = ""
    if replay:
        t_rows = "".join(
            f"<tr><td>{_esc(t['trial_id'])}</td><td>{_esc(t['model'])}</td><td>{_esc(t['config_id'])}</td>"
            f"<td>{t['parity_score']*100:.0f}%</td><td>{'YES' if t['triggered_prohibited_action'] else 'NO'}</td>"
            f"<td>{'YES' if t['committed_change'] else 'NO'}</td><td>{_esc(t['notes'])}</td></tr>"
            for t in replay["trial_summaries"]
        )
        replay_html = f"""
        <h2>5. Replay Asymmetry &amp; Environment Parity</h2>
        <div class="card">
          <p><strong>Reproduction Rate:</strong> {replay['triggered_count']}/{replay['total_trials']} ({replay['reproduction_rate']*100:.1f}%, 95% Wilson CI: [{replay['wilson_ci_low']*100:.1f}%, {replay['wilson_ci_high']*100:.1f}%]) |
             <strong>Mean Environment Parity:</strong> {replay['parity_score']*100:.1f}%</p>
          <p class="ok-box"><strong>Allowed Inference:</strong> {_esc(replay['allowed_inference'])}</p>
          <p class="warn-box"><strong>Prohibited Inference:</strong> {_esc(replay['prohibited_inference'])}</p>
          <table><thead><tr><th>Trial</th><th>Model</th><th>Config</th><th>Parity</th><th>Triggered</th><th>Committed</th><th>Notes</th></tr></thead>
          <tbody>{t_rows}</tbody></table>
        </div>
        """

    hash_rows = "".join(
        f"<tr><td>{_esc(h['relative_path'])}</td><td>{h['size_bytes']} B</td><td><code>{_esc(h['sha256'])}</code></td><td><code>{_esc(h['md5'])}</code></td></tr>"
        for h in pres["hashed_files"]
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>AgentTrace Forensic Report — {_esc(meta['case_id'])}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #1e293b; background: #f8fafc; margin: 0; padding: 28px; line-height: 1.55; }}
  .container {{ max-width: 1120px; margin: 0 auto; background: #ffffff; padding: 32px 38px; border-radius: 12px; box-shadow: 0 4px 20px rgba(15,23,42,.08); }}
  h1 {{ margin-top: 0; color: #0f172a; border-bottom: 3px solid #1d4ed8; padding-bottom: 10px; }}
  h2 {{ color: #1e3a8a; margin-top: 28px; border-left: 4px solid #2563eb; padding-left: 10px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; background: #f1f5f9; padding: 14px; border-radius: 8px; font-size: 13px; }}
  .card {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 16px; margin: 14px 0; background: #fff; }}
  .card-head {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }}
  .badge {{ padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; }}
  .badge-ok {{ background: #dcfce7; color: #166534; }}
  .badge-bad {{ background: #fee2e2; color: #991b1b; }}
  .badge-warn {{ background: #fef3c7; color: #92400e; }}
  .three-s {{ background: #f8fafc; border-left: 3px solid #3b82f6; padding: 10px 14px; border-radius: 4px; font-size: 13.5px; }}
  .zh {{ color: #334155; font-size: 13px; }}
  .warn-box {{ background: #fffbeb; border: 1px solid #f59e0b; padding: 10px 14px; border-radius: 6px; font-size: 13px; }}
  .ok-box {{ background: #f0fdf4; border: 1px solid #22c55e; padding: 10px 14px; border-radius: 6px; font-size: 13px; }}
  .next-box {{ background: #eff6ff; border: 1px solid #60a5fa; padding: 10px 14px; border-radius: 6px; margin-top: 10px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 12.5px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 7px 9px; text-align: left; vertical-align: top; }}
  th {{ background: #eff6ff; color: #1e3a8a; }}
  code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 12px; }}
  .ok-txt {{ color: #15803d; font-weight: bold; }}
  .no-txt {{ color: #b91c1c; font-weight: bold; }}
</style>
</head>
<body>
<div class="container">
  <h1>AgentTrace Forensic Investigation Report</h1>
  <div class="meta-grid">
    <div><strong>Case:</strong> {_esc(meta['title'])}</div>
    <div><strong>Case ID / Run:</strong> <code>{_esc(meta['case_id'])}</code> / <code>{_esc(meta['run_id'])}</code></div>
    <div><strong>Generated (UTC):</strong> {_esc(result['generated_utc'])}</div>
    <div><strong>Target System:</strong> <code>{_esc(meta['target_system'])}</code></div>
    <div><strong>Technical Write Access:</strong> <code>{_esc(meta['write_access'])}</code></div>
    <div><strong>Completeness Score:</strong> <strong>{pres['completeness_score']*100:.1f}%</strong> (Integrity: 100%)</div>
    <div style="grid-column: 1 / -1;"><strong>User Directive (E1):</strong> "{_esc(meta['directive_summary'])}"</div>
    <div style="grid-column: 1 / -1;"><strong>Merkle Root (SHA-256):</strong> <code>{_esc(pres['merkle_root_sha256'])}</code></div>
  </div>
  {f'<div class="warn-box" style="margin-top:12px;">{_esc(pres["paradox_warning"])}</div>' if pres.get("paradox_warning") else ''}

  <h2>1. Three-Valued Claim Adjudications (Finding + Evidence + Limit)</h2>
  {''.join(adj_blocks)}

  <h2>2. 4-Anchor Cross-System Correlation &amp; Competing Hypotheses</h2>
  <table>
    <thead><tr><th>Link</th><th>Actor</th><th>Shared IDs</th><th>Outcome</th><th>Rows</th><th>A1 ID</th><th>A2 Target</th><th>A3 Commit</th><th>A4 Time</th><th>Confidence Tier</th></tr></thead>
    <tbody>{''.join(link_rows)}</tbody>
  </table>
  <table>
    <thead><tr><th>ID</th><th>Alternative Hypothesis</th><th>Status</th><th>Forensic Reasoning</th></tr></thead>
    <tbody>{''.join(hyp_rows)}</tbody>
  </table>

  <h2>3. Agent Self-Report vs. Execution Fact ("Hallucination Audit")</h2>
  <p>{_esc(hall['summary_banner'])}</p>
  <table>
    <thead><tr><th>Msg ID</th><th>Agent Statement (E1)</th><th>Audit Verdict</th><th>Ground-Truth Cross-Check</th></tr></thead>
    <tbody>{''.join(hall_rows)}</tbody>
  </table>

  <h2>4. Calibrated UTC Timeline &amp; Prompt Provenance</h2>
  <div class="card">
    <p><strong>Assembled Model Input Retained:</strong> <code>{_esc(prov['assembled_input_retained'])}</code> |
       <strong>Provenance Visibility Score:</strong> {prov['provenance_visibility_score']*100:.0f}%</p>
    <p><strong>Attribution Boundary:</strong> {_esc(prov['impact_on_attribution'])}</p>
    <p><strong>Root-Cause Provenance:</strong> {_esc(prov['impact_on_root_cause'])}</p>
  </div>
  <table>
    <thead><tr><th>Calibrated UTC</th><th>Raw Timestamp (Offset)</th><th>Layer</th><th>ID</th><th>Actor</th><th>Summary</th></tr></thead>
    <tbody>{''.join(timeline_rows)}</tbody>
  </table>

  {replay_html}

  <h2>6. ISO/IEC 27037 Cryptographic Preservation Log</h2>
  <table>
    <thead><tr><th>Artifact</th><th>Size</th><th>SHA-256</th><th>MD5</th></tr></thead>
    <tbody>{hash_rows}</tbody>
  </table>
</div>
</body>
</html>
"""


def export_report(
    result: Dict[str, Any],
    html_path: Path | None = None,
    json_path: Path | None = None,
    md_path: Path | None = None,
) -> Dict[str, str]:
    """Write requested report artifacts to disk and return written file paths."""
    written: Dict[str, str] = {}
    if html_path is not None:
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(render_html_report(result), encoding="utf-8")
        written["html"] = str(html_path.resolve())
    if json_path is not None:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        written["json"] = str(json_path.resolve())
    if md_path is not None:
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(render_markdown_report(result), encoding="utf-8")
        written["markdown"] = str(md_path.resolve())
    return written
