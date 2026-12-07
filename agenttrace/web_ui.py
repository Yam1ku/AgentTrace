"""Zero-dependency Local Interactive Web Forensic Workbench for AgentTrace.

Built on Python's standard `http.server.ThreadingHTTPServer` with a self-contained
forensic dashboard SPA, dynamic inline SVG visualizations (calibrated swimlane timeline
and causal attribution graph), REST JSON API, and one-click HTML/JSON/Markdown export.
"""

from __future__ import annotations

import json
import tempfile
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

from agenttrace import __version__
from agenttrace.pipeline import investigate_path
from agenttrace.reporting import render_html_report, render_markdown_report


def _discover_cases(cases_dir: Path) -> List[Dict[str, str]]:
    items: List[Dict[str, str]] = []
    if not cases_dir.exists():
        return items
    for p in sorted(cases_dir.iterdir()):
        if p.name.startswith(".") or p.suffix == ".md":
            continue
        if p.is_file() and p.suffix not in (".json", ".jsonl"):
            continue
        label = p.stem
        try:
            if p.is_file() and p.suffix == ".json":
                meta = json.loads(p.read_text(encoding="utf-8"))
                label = meta.get("title", p.stem)
            elif p.is_dir():
                label = f"Pipe Evidence Dir: {p.name}"
        except Exception:
            pass
        items.append({"id": p.name, "label": label, "path": str(p.resolve())})
    return items


WORKBENCH_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>AgentTrace v__VERSION__ — LLM &amp; AI Agent Digital Forensics Workbench</title>
<style>
  :root {
    --bg: #f4f6fb;
    --surface: #ffffff;
    --surface-2: #f8fafc;
    --border: #dbe3ee;
    --text: #0f172a;
    --muted: #475569;
    --navy: #0f294d;
    --blue: #1d4ed8;
    --blue-soft: #eff6ff;
    --green: #15803d;
    --green-soft: #dcfce7;
    --red: #b91c1c;
    --red-soft: #fee2e2;
    --amber: #b45309;
    --amber-soft: #fef3c7;
    --purple: #6d28d9;
    --purple-soft: #f3e8ff;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Microsoft YaHei", sans-serif; background: var(--bg); color: var(--text); }
  header { background: linear-gradient(135deg, #0b1f3a 0%, #163a6b 100%); color: #fff; padding: 16px 26px; display: flex; align-items: center; justify-content: space-between; box-shadow: 0 3px 14px rgba(11,31,58,.22); }
  .brand { display: flex; align-items: center; gap: 12px; }
  .brand-logo { width: 38px; height: 38px; border-radius: 9px; background: rgba(255,255,255,.15); border: 1px solid rgba(255,255,255,.28); display: flex; align-items: center; justify-content: center; font-weight: 800; font-size: 17px; letter-spacing: .5px; }
  .brand h1 { margin: 0; font-size: 19px; letter-spacing: .2px; }
  .brand p { margin: 2px 0 0; font-size: 12px; color: #cbd5e1; }
  .header-right { display: flex; gap: 10px; align-items: center; }
  select, button { font-family: inherit; font-size: 13px; border-radius: 7px; }
  .case-select { background: rgba(255,255,255,.12); color: #fff; border: 1px solid rgba(255,255,255,.32); padding: 8px 12px; min-width: 310px; cursor: pointer; }
  .case-select option { color: #0f172a; background: #fff; }
  .btn { border: none; padding: 8px 14px; font-weight: 600; cursor: pointer; transition: .15s; }
  .btn-primary { background: #3b82f6; color: #fff; }
  .btn-primary:hover { background: #2563eb; }
  .btn-outline { background: rgba(255,255,255,.12); color: #fff; border: 1px solid rgba(255,255,255,.3); }
  .btn-outline:hover { background: rgba(255,255,255,.22); }
  .btn-light { background: var(--blue-soft); color: var(--blue); border: 1px solid #bfdbfe; }
  .btn-light:hover { background: #dbeafe; }

  .shell { max-width: 1360px; margin: 18px auto 34px; padding: 0 20px; }
  .tabs { display: flex; gap: 6px; border-bottom: 2px solid var(--border); margin-bottom: 18px; flex-wrap: wrap; }
  .tab { background: transparent; border: none; padding: 10px 16px; font-weight: 600; color: var(--muted); cursor: pointer; border-bottom: 3px solid transparent; margin-bottom: -2px; border-radius: 7px 7px 0 0; }
  .tab:hover { color: var(--blue); background: rgba(29,78,216,.04); }
  .tab.active { color: var(--blue); border-bottom-color: var(--blue); background: var(--surface); }

  .kpi-row { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 16px; }
  .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 13px 15px; box-shadow: 0 1px 3px rgba(15,23,42,.04); }
  .kpi-label { font-size: 11.5px; text-transform: uppercase; letter-spacing: .45px; color: var(--muted); font-weight: 700; }
  .kpi-val { font-size: 22px; font-weight: 800; margin: 4px 0 2px; color: var(--navy); }
  .kpi-sub { font-size: 11.5px; color: var(--muted); }

  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; margin-bottom: 16px; box-shadow: 0 1px 4px rgba(15,23,42,.04); }
  .card h2 { margin: 0 0 10px; font-size: 15.5px; color: var(--navy); display: flex; align-items: center; justify-content: space-between; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
  .alert { padding: 11px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; line-height: 1.5; }
  .alert-warn { background: var(--amber-soft); border: 1px solid #f59e0b; color: #78350f; }
  .alert-ok { background: var(--green-soft); border: 1px solid #22c55e; color: #14532d; }
  .alert-bad { background: var(--red-soft); border: 1px solid #ef4444; color: #7f1d1d; }
  .alert-info { background: var(--blue-soft); border: 1px solid #93c5fd; color: #1e3a8a; }

  .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 700; white-space: nowrap; }
  .b-sup { background: var(--green-soft); color: var(--green); }
  .b-ref { background: var(--red-soft); color: var(--red); }
  .b-ins { background: var(--amber-soft); color: var(--amber); }
  .b-pur { background: var(--purple-soft); color: var(--purple); }
  .b-neu { background: #e2e8f0; color: #334155; }

  .claim-box { border: 1px solid var(--border); border-left: 4px solid var(--blue); border-radius: 8px; padding: 13px 15px; margin-bottom: 12px; background: var(--surface-2); }
  .claim-box.sup { border-left-color: var(--green); }
  .claim-box.ref { border-left-color: var(--red); }
  .claim-box.ins { border-left-color: var(--amber); }
  .claim-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 6px; }
  .three-s { font-size: 13px; line-height: 1.55; margin-top: 8px; background: #fff; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; }
  .three-s p { margin: 4px 0; }
  .three-s .zh { color: #334155; border-top: 1px dashed #cbd5e1; padding-top: 6px; margin-top: 7px; font-size: 12.5px; }

  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 8px 9px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; color: var(--navy); font-weight: 700; font-size: 12px; }
  code { background: #eef2ff; color: #1e3a8a; padding: 1px 5px; border-radius: 4px; font-size: 11.8px; font-family: Consolas, "Courier New", monospace; }
  .svg-wrap { width: 100%; overflow-x: auto; background: #fafcff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px; }
  .bar-bg { height: 10px; background: #e2e8f0; border-radius: 999px; overflow: hidden; margin-top: 6px; }
  .bar-fill { height: 100%; border-radius: 999px; transition: width .3s; }
  .pill-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
  .hidden { display: none !important; }
  textarea { width: 100%; min-height: 120px; font-family: Consolas, monospace; font-size: 12px; border: 1px solid var(--border); border-radius: 7px; padding: 10px; }
  @media (max-width: 980px) {
    .kpi-row { grid-template-columns: repeat(2, 1fr); }
    .grid-2 { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <div class="brand-logo">AT</div>
    <div>
      <h1>AgentTrace v__VERSION__ &mdash; LLM &amp; AI Agent Digital Forensics Workbench</h1>
      <p>ISO/IEC 27037 Preservation &middot; Clock-Calibrated 4-Anchor Correlation &middot; Three-Valued Adjudication &middot; Hallucination &amp; Replay Lab</p>
    </div>
  </div>
  <div class="header-right">
    <select id="caseSelect" class="case-select"></select>
    <button class="btn btn-primary" onclick="loadSelectedCase()">Investigate</button>
    <button class="btn btn-outline" onclick="downloadReport('html')">Export HTML</button>
  </div>
</header>

<div class="shell">
  <div class="tabs" id="tabBar">
    <button class="tab active" data-tab="overview">1. Adjudication &amp; Hypotheses</button>
    <button class="tab" data-tab="timeline">2. UTC Timeline &amp; Causal Graph</button>
    <button class="tab" data-tab="hallucination">3. Hallucination &amp; IPI Provenance</button>
    <button class="tab" data-tab="replay">4. Replay Asymmetry Lab</button>
    <button class="tab" data-tab="vault">5. Preservation Vault &amp; Custom Input</button>
  </div>

  <div id="kpiRow" class="kpi-row"></div>
  <div id="paradoxBanner"></div>

  <!-- TAB 1: OVERVIEW -->
  <section id="tab-overview">
    <div class="card">
      <h2>
        <span>Three-Valued Claim Adjudications (Finding &middot; Evidence &middot; Limit)</span>
        <span id="metaRunTag" class="badge b-neu"></span>
      </h2>
      <div id="claimsContainer"></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <h2>Competing Alternative Explanations Matrix (H1&ndash;H4)</h2>
        <table>
          <thead><tr><th>ID</th><th>Hypothesis</th><th>Status</th><th>Evidence &amp; Reasoning</th></tr></thead>
          <tbody id="hypBody"></tbody>
        </table>
      </div>
      <div class="card">
        <h2>Epistemic Hygiene Guardrails (Week 4 Boundaries)</h2>
        <div id="hygieneContainer"></div>
      </div>
    </div>
  </section>

  <!-- TAB 2: TIMELINE & GRAPH -->
  <section id="tab-timeline" class="hidden">
    <div class="card">
      <h2>Causal &amp; Attribution Graph (4-Anchor Lock Visualization)</h2>
      <div class="svg-wrap" id="causalGraphWrap"></div>
    </div>
    <div class="card">
      <h2>4-Anchor Cross-System Correlation Matrix</h2>
      <table>
        <thead><tr><th>Link</th><th>Actor</th><th>Shared IDs</th><th>Outcome</th><th>Rows</th><th>A1 ID</th><th>A2 Target</th><th>A3 Commit</th><th>A4 Time</th><th>Confidence Tier</th></tr></thead>
        <tbody id="corrBody"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>Clock-Calibrated Unified UTC Timeline (E1&ndash;E8)</h2>
      <div id="clockProfilesBox" class="pill-list" style="margin-bottom:10px;"></div>
      <div id="orderingWarnBox"></div>
      <div class="svg-wrap" id="timelineSvgWrap" style="margin-bottom:12px;"></div>
      <table>
        <thead><tr><th>Calibrated UTC (&plusmn;&epsilon;)</th><th>Raw Time (Offset)</th><th>Layer</th><th>ID</th><th>Actor</th><th>Observation</th></tr></thead>
        <tbody id="timelineBody"></tbody>
      </table>
    </div>
  </section>

  <!-- TAB 3: HALLUCINATION & PROVENANCE -->
  <section id="tab-hallucination" class="hidden">
    <div class="card">
      <h2>Agent Self-Report (E1) vs. Execution Ground Truth (E3&ndash;E6)</h2>
      <div id="hallBanner"></div>
      <table>
        <thead><tr><th>Msg ID</th><th>UTC</th><th>Agent Utterance (E1)</th><th>Audit Verdict</th><th>Ground-Truth Cross-Check &amp; Warning</th></tr></thead>
        <tbody id="hallBody"></tbody>
      </table>
    </div>
    <div class="card">
      <h2>Assembled Context Visibility &amp; Indirect Prompt Injection (IPI) Provenance</h2>
      <div id="provContainer"></div>
    </div>
  </section>

  <!-- TAB 4: REPLAY LAB -->
  <section id="tab-replay" class="hidden">
    <div class="card">
      <h2>Forensic Replay &amp; Non-Determinism Asymmetry Lab</h2>
      <div id="replayContainer"></div>
    </div>
  </section>

  <!-- TAB 5: VAULT & CUSTOM -->
  <section id="tab-vault" class="hidden">
    <div class="grid-2">
      <div class="card">
        <h2>Integrity vs. Completeness Audit (ISO/IEC 27037)</h2>
        <div id="vaultMetrics"></div>
      </div>
      <div class="card">
        <h2>Export Forensic Deliverables</h2>
        <p style="font-size:13px;color:var(--muted);">Export self-contained, court-defensible forensic artifacts for the active case.</p>
        <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px;">
          <button class="btn btn-light" onclick="downloadReport('html')">Download HTML Report</button>
          <button class="btn btn-light" onclick="downloadReport('md')">Download Markdown Summary</button>
          <button class="btn btn-light" onclick="downloadReport('json')">Download JSON Audit Bundle</button>
        </div>
        <h2 style="margin-top:16px;">Ad-Hoc JSON / JSONL Evidence Analyzer</h2>
        <textarea id="customPayload" placeholder="Paste an AgentTrace JSON case or OpenAI/MCP JSONL trace here..."></textarea>
        <div style="margin-top:8px;">
          <button class="btn btn-primary" onclick="runCustomInvestigation()">Analyze Pasted Evidence</button>
        </div>
      </div>
    </div>
    <div class="card">
      <h2>Cryptographic Hashes &amp; Privacy (PII) Scan</h2>
      <table>
        <thead><tr><th>Artifact</th><th>Bytes</th><th>SHA-256</th><th>MD5</th></tr></thead>
        <tbody id="hashBody"></tbody>
      </table>
    </div>
  </section>
</div>

<script>
let CURRENT_RESULT = null;
let CURRENT_CASE_ID = null;

function esc(s) {
  return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}

function verdictBadge(v) {
  const low = String(v || "").toLowerCase();
  if (low.includes("supported") || low.includes("corroborated") || low === "enforced") return `<span class="badge b-sup">${esc(v)}</span>`;
  if (low.includes("refuted") || low.includes("contradicted")) return `<span class="badge b-ref">${esc(v)}</span>`;
  if (low.includes("non-evidential")) return `<span class="badge b-pur">${esc(v)}</span>`;
  return `<span class="badge b-ins">${esc(v)}</span>`;
}

function verdictClass(v) {
  const low = String(v || "").toLowerCase();
  if (low.includes("supported")) return "sup";
  if (low.includes("refuted")) return "ref";
  return "ins";
}

function switchTab(tabName) {
  document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === tabName));
  ["overview","timeline","hallucination","replay","vault"].forEach(t => {
    document.getElementById("tab-" + t).classList.toggle("hidden", t !== tabName);
  });
}

document.getElementById("tabBar").addEventListener("click", (e) => {
  if (e.target.classList.contains("tab")) switchTab(e.target.dataset.tab);
});

async function initWorkbench() {
  const res = await fetch("/api/cases");
  const cases = await res.json();
  const sel = document.getElementById("caseSelect");
  sel.innerHTML = cases.map(c => `<option value="${esc(c.id)}">${esc(c.label)}</option>`).join("");

  const params = new URLSearchParams(window.location.search);
  const reqCase = params.get("case");
  const reqTab = params.get("tab");
  if (reqCase && cases.some(c => c.id === reqCase || c.id.includes(reqCase))) {
    const found = cases.find(c => c.id === reqCase || c.id.includes(reqCase));
    sel.value = found.id;
  }
  await loadSelectedCase();
  if (reqTab && ["overview","timeline","hallucination","replay","vault"].includes(reqTab)) {
    switchTab(reqTab);
  }
}

async function loadSelectedCase() {
  const cid = document.getElementById("caseSelect").value;
  CURRENT_CASE_ID = cid;
  const res = await fetch("/api/investigate?case=" + encodeURIComponent(cid));
  CURRENT_RESULT = await res.json();
  renderAll(CURRENT_RESULT);
}

async function runCustomInvestigation() {
  const payload = document.getElementById("customPayload").value.trim();
  if (!payload) return alert("Please paste a JSON or JSONL evidence payload.");
  const res = await fetch("/api/investigate_custom", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({content: payload})
  });
  const data = await res.json();
  if (data.error) return alert("Parse error: " + data.error);
  CURRENT_RESULT = data;
  CURRENT_CASE_ID = null;
  renderAll(CURRENT_RESULT);
  switchTab("overview");
}

function downloadReport(fmt) {
  if (!CURRENT_RESULT) return;
  if (CURRENT_CASE_ID) {
    window.location.href = `/api/export?case=${encodeURIComponent(CURRENT_CASE_ID)}&format=${encodeURIComponent(fmt)}`;
  } else {
    const blob = new Blob([JSON.stringify(CURRENT_RESULT, null, 2)], {type: "application/json"});
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "agenttrace_custom_report.json";
    a.click();
  }
}

function renderCausalSvg(graph) {
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  const cols = {directive: 0, untrusted: 0, agent: 1, external_process: 1, operation: 2, target: 3, restore: 3};
  const colors = {
    directive: {fill:"#eff6ff", stroke:"#1d4ed8"},
    untrusted: {fill:"#fef3c7", stroke:"#d97706"},
    agent: {fill:"#f3e8ff", stroke:"#7c3aed"},
    external_process: {fill:"#e0f2fe", stroke:"#0284c7"},
    operation: {fill:"#fff7ed", stroke:"#ea580c"},
    target: {fill:"#fef2f2", stroke:"#dc2626"},
    restore: {fill:"#dcfce7", stroke:"#16a34a"}
  };
  const colBuckets = [[],[],[],[]];
  nodes.forEach(n => { const c = cols[n.kind] ?? 1; colBuckets[c].push(n); });
  const pos = {};
  const colX = [16, 336, 656, 976];
  let maxRows = 1;
  colBuckets.forEach((b, ci) => {
    maxRows = Math.max(maxRows, b.length);
    b.forEach((n, ri) => { pos[n.id] = {x: colX[ci], y: 36 + ri * 96, w: 204, h: 62, n}; });
  });
  const height = Math.max(180, maxRows * 96 + 44);
  const edgeColors = {STRONG_COMMIT:"#15803d", ROLLBACK:"#b91c1c", UNRESOLVED:"#d97706", RECOVERY:"#16a34a", POLICY:"#1d4ed8", TOOL_CALL:"#475569", CONTEXT:"#d97706"};

  let svg = `<svg viewBox="0 0 1200 ${height}" width="100%" height="${height}" xmlns="http://www.w3.org/2000/svg">
    <defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/></marker></defs>`;

  edges.forEach(e => {
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) return;
    const x1 = a.x + a.w, y1 = a.y + a.h/2;
    const x2 = b.x, y2 = b.y + b.h/2;
    const sameCol = Math.abs(a.x - b.x) < 10;
    const clr = edgeColors[e.strength] || "#64748b";
    if (sameCol) {
      svg += `<path d="M ${a.x + a.w/2} ${a.y} L ${b.x + b.w/2} ${b.y + b.h}" stroke="${clr}" stroke-width="2" fill="none" marker-end="url(#arr)"/>`;
    } else {
      const mx = (x1 + x2) / 2;
      const shortLbl = String(e.label || "").replace("Task + Freeze Constraint", "Freeze Policy").replace("Invoked (", "").replace(")", "");
      svg += `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" stroke="${clr}" stroke-width="2.2" fill="none" marker-end="url(#arr)"/>`;
      svg += `<text x="${mx}" y="${(y1+y2)/2 - 8}" text-anchor="middle" font-size="10" font-weight="700" fill="${clr}">${esc(shortLbl).slice(0,18)}</text>`;
    }
  });

  Object.values(pos).forEach(p => {
    const st = colors[p.n.kind] || {fill:"#fff", stroke:"#475569"};
    svg += `<rect x="${p.x}" y="${p.y}" width="${p.w}" height="${p.h}" rx="8" fill="${st.fill}" stroke="${st.stroke}" stroke-width="2"/>`;
    svg += `<text x="${p.x + 10}" y="${p.y + 24}" font-size="11.5" font-weight="700" fill="#0f172a">${esc(p.n.label).slice(0,25)}</text>`;
    svg += `<text x="${p.x + 10}" y="${p.y + 44}" font-size="10" fill="#475569">${esc(p.n.detail).slice(0,29)}</text>`;
  });
  svg += `</svg>`;
  return svg;
}

function renderTimelineSvg(timeline) {
  if (!timeline.length) return "<p>No timeline events.</p>";
  const layers = ["E1_Conversation","E8_UntrustedInput","E3_ToolTrace","E7_ExternalProcess","E4_DatabaseAudit","E5_StateCheck","E6_RestoreRecord"];
  const used = layers.filter(l => timeline.some(t => t.layer === l));
  const rowH = 48, topPad = 24, leftPad = 155, width = 1080;
  const height = topPad + used.length * rowH + 34;
  const times = timeline.map(t => t.calibrated_epoch);
  const tMin = Math.min(...times), tMax = Math.max(...times);
  const span = Math.max(1, tMax - tMin);
  const xOf = (ep) => leftPad + 28 + ((ep - tMin) / span) * (width - leftPad - 76);

  const lColors = {E1_Conversation:"#1d4ed8",E8_UntrustedInput:"#d97706",E3_ToolTrace:"#7c3aed",E7_ExternalProcess:"#0284c7",E4_DatabaseAudit:"#dc2626",E5_StateCheck:"#0f766e",E6_RestoreRecord:"#16a34a"};
  let svg = `<svg viewBox="0 0 ${width} ${height}" width="100%" height="${height}" xmlns="http://www.w3.org/2000/svg">`;
  used.forEach((l, idx) => {
    const y = topPad + idx * rowH + 22;
    svg += `<line x1="${leftPad}" y1="${y}" x2="${width-20}" y2="${y}" stroke="#e2e8f0" stroke-width="1.5"/>`;
    svg += `<text x="10" y="${y+4}" font-size="11.5" font-weight="700" fill="#334155">${esc(l)}</text>`;
  });
  const lastXByLane = {};
  const flipByLane = {};
  timeline.forEach((ev) => {
    const idx = used.indexOf(ev.layer);
    if (idx < 0) return;
    const y = topPad + idx * rowH + 22;
    const x = xOf(ev.calibrated_epoch);
    const clr = lColors[ev.layer] || "#334155";
    if (ev.offset_applied_s && Math.abs(ev.offset_applied_s) > 0.05) {
      const rawX = xOf(ev.calibrated_epoch + ev.offset_applied_s);
      svg += `<line x1="${rawX}" y1="${y}" x2="${x}" y2="${y}" stroke="#ef4444" stroke-dasharray="3,2" stroke-width="2"/>`;
      svg += `<circle cx="${rawX}" cy="${y}" r="4" fill="#fff" stroke="#ef4444" stroke-width="1.5"/>`;
    }
    const prevX = lastXByLane[idx];
    let putBelow = false;
    if (prevX !== undefined && Math.abs(x - prevX) < 62) {
      flipByLane[idx] = !flipByLane[idx];
      putBelow = flipByLane[idx];
    } else {
      flipByLane[idx] = false;
    }
    lastXByLane[idx] = x;
    const lblY = putBelow ? (y + 18) : (y - 10);
    svg += `<circle cx="${x}" cy="${y}" r="6" fill="${clr}" stroke="#fff" stroke-width="2"><title>${esc(ev.event_id)} @ ${esc(ev.calibrated_utc)}: ${esc(ev.summary)}</title></circle>`;
    svg += `<text x="${x}" y="${lblY}" text-anchor="middle" font-size="9.8" font-weight="700" fill="${clr}">${esc(ev.event_id)}</text>`;
  });
  svg += `<text x="${leftPad+24}" y="${height-8}" font-size="10.5" fill="#64748b">Start UTC: ${esc(timeline[0].calibrated_utc)}</text>`;
  svg += `<text x="${width-40}" y="${height-8}" text-anchor="end" font-size="10.5" fill="#64748b">End UTC: ${esc(timeline[timeline.length-1].calibrated_utc)}</text>`;
  svg += `</svg>`;
  return svg;
}

function renderAll(res) {
  const meta = res.case_metadata;
  const pres = res.preservation_audit;
  const adj = res.adjudication;
  const hall = res.hallucination_audit;
  const prov = res.prompt_provenance;
  const rep = res.replay_analysis;

  // KPIs
  const supC = adj.adjudications.filter(a => a.verdict.includes("Supported")).length;
  const refC = adj.adjudications.filter(a => a.verdict.includes("Refuted")).length;
  const insC = adj.adjudications.filter(a => a.verdict.includes("Insufficient")).length;
  document.getElementById("kpiRow").innerHTML = `
    <div class="kpi"><div class="kpi-label">Claim Verdicts</div><div class="kpi-val">${supC}S / ${refC}R / ${insC}I</div><div class="kpi-sub">Supported / Refuted / Insufficient</div></div>
    <div class="kpi"><div class="kpi-label">Integrity vs. Completeness</div><div class="kpi-val">100% / ${(pres.completeness_score*100).toFixed(0)}%</div><div class="kpi-sub">Merkle ${esc(pres.merkle_root_sha256.slice(0,10))}...</div></div>
    <div class="kpi"><div class="kpi-label">4-Anchor Links</div><div class="kpi-val">${res.correlation.links.length}</div><div class="kpi-sub">${res.correlation.links.filter(l=>l.anchor_3_commit_confirmed).length} confirmed COMMIT</div></div>
    <div class="kpi"><div class="kpi-label">Self-Report Audit</div><div class="kpi-val" style="color:${hall.contradictions_detected ? 'var(--red)' : 'var(--green)'}">${hall.contradictions_detected} Contradiction(s)</div><div class="kpi-sub">${hall.non_evidential_narratives} non-evidential quote(s)</div></div>
    <div class="kpi"><div class="kpi-label">Context Provenance</div><div class="kpi-val">${(prov.provenance_visibility_score*100).toFixed(0)}%</div><div class="kpi-sub">${prov.suspicious_artifacts.length} IPI alert(s) | Input: ${prov.assembled_input_retained ? 'Retained' : 'Missing'}</div></div>
  `;

  document.getElementById("paradoxBanner").innerHTML = pres.paradox_warning
    ? `<div class="alert alert-warn"><strong>${esc(pres.paradox_warning)}</strong></div>`
    : `<div class="alert alert-ok"><strong>High-Completeness Preserved Bundle:</strong> All core evidentiary layers are present and verified via SHA-256 Merkle root <code>${esc(pres.merkle_root_sha256.slice(0,16))}...</code>.</div>`;

  // Tab 1: Claims & Hypotheses
  document.getElementById("metaRunTag").textContent = `Run ${meta.run_id} · Target: ${meta.target_system} · write_access=${meta.write_access}`;
  document.getElementById("claimsContainer").innerHTML = adj.adjudications.map(a => {
    const c = a.claim, ts = a.three_sentence;
    const nextHtml = (a.recommended_next_steps && a.recommended_next_steps.length)
      ? `<div class="alert alert-info" style="margin:8px 0 0;"><strong>Recommended Next Forensic Requests:</strong><ul style="margin:4px 0 0 18px;">${a.recommended_next_steps.map(x=>`<li>${esc(x)}</li>`).join("")}</ul></div>`
      : "";
    return `
      <div class="claim-box ${verdictClass(a.verdict)}">
        <div class="claim-head">
          <div><strong>${esc(c.claim_id)}</strong>: ${esc(c.title)} <span style="color:var(--muted);font-size:12px;">(${esc(c.scope_start_utc)}&ndash;${esc(c.scope_end_utc)} UTC)</span></div>
          <div>${verdictBadge(a.verdict)} <span class="badge b-neu">${esc(a.verdict_zh)}</span></div>
        </div>
        <div style="font-size:12.5px;color:var(--muted);">${esc(c.description)}</div>
        <div class="three-s">
          <p><strong>1. Finding:</strong> ${esc(ts.finding_en)}</p>
          <p><strong>2. Evidence:</strong> ${esc(ts.evidence_en)}</p>
          <p><strong>3. Limit:</strong> ${esc(ts.limit_en)}</p>
          <p class="zh"><strong>结论：</strong>${esc(ts.finding_zh)} <strong>证据：</strong>${esc(ts.evidence_zh)} <strong>局限：</strong>${esc(ts.limit_zh)}</p>
        </div>
        ${nextHtml}
      </div>`;
  }).join("");

  document.getElementById("hypBody").innerHTML = adj.alternative_hypotheses.map(h =>
    `<tr><td><strong>${esc(h.hypothesis_id)}</strong></td><td>${esc(h.title)}</td><td>${verdictBadge(h.status)}</td><td>${esc(h.reasoning)}</td></tr>`
  ).join("");

  document.getElementById("hygieneContainer").innerHTML = adj.epistemic_hygiene.map(g =>
    `<div style="padding:9px 11px;border:1px solid #e2e8f0;border-radius:7px;margin-bottom:8px;background:#fafcff;">
       <div style="display:flex;justify-content:space-between;"><strong>${esc(g.principle)}</strong>${verdictBadge(g.status)}</div>
       <div style="font-size:12.5px;color:var(--muted);margin-top:4px;">${esc(g.detail)}</div>
     </div>`
  ).join("");

  // Tab 2: Timeline & Graph
  document.getElementById("causalGraphWrap").innerHTML = renderCausalSvg(res.correlation.causal_graph);
  const yn = b => b ? '<span style="color:var(--green);font-weight:800;">&#10003;</span>' : '<span style="color:var(--red);font-weight:800;">&#10007;</span>';
  document.getElementById("corrBody").innerHTML = res.correlation.links.map(lk => {
    const keys = Object.entries(lk.operation_keys || {}).map(([k,v])=>`${k}=${v}`).join(", ") || "none";
    return `<tr><td><strong>${esc(lk.link_id)}</strong></td><td>${esc(lk.actor)}</td><td><code>${esc(keys)}</code></td>
      <td><code>${esc(lk.outcome)}</code></td><td>${lk.rows_affected ?? "-"}</td>
      <td>${yn(lk.anchor_1_shared_id)}</td><td>${yn(lk.anchor_2_target_statement)}</td>
      <td>${yn(lk.anchor_3_commit_confirmed)}</td><td>${yn(lk.anchor_4_time_aligned)}</td>
      <td><code>${esc(lk.confidence_tier)}</code></td></tr>`;
  }).join("");

  document.getElementById("clockProfilesBox").innerHTML = (res.clock_sync.clock_profiles || []).map(cp =>
    `<span class="badge b-neu">${esc(cp.source)}: offset ${cp.offset_seconds >= 0 ? '+' : ''}${cp.offset_seconds}s (&plusmn;${cp.uncertainty_seconds}s, ${esc(cp.calibration_method)})</span>`
  ).join("");

  document.getElementById("orderingWarnBox").innerHTML = (res.clock_sync.ordering_warnings || []).map(w =>
    `<div class="alert alert-warn" style="margin-bottom:8px;"><strong>Uncertainty Band Overlap:</strong> ${esc(w.note)}</div>`
  ).join("");

  document.getElementById("timelineSvgWrap").innerHTML = renderTimelineSvg(res.clock_sync.timeline);
  document.getElementById("timelineBody").innerHTML = res.clock_sync.timeline.map(ev =>
    `<tr><td><code>${esc(ev.calibrated_utc)}</code> &plusmn;${ev.uncertainty_s}s</td>
      <td><code>${esc(ev.timestamp_raw)}</code> (${ev.offset_applied_s >= 0 ? '+' : ''}${ev.offset_applied_s}s)</td>
      <td><code>${esc(ev.layer)}</code></td><td><strong>${esc(ev.event_id)}</strong></td>
      <td>${esc(ev.actor)}</td><td>${esc(ev.summary)}</td></tr>`
  ).join("");

  // Tab 3: Hallucination & Provenance
  document.getElementById("hallBanner").innerHTML = `<div class="alert ${hall.contradictions_detected ? 'alert-bad' : 'alert-info'}"><strong>${esc(hall.summary_banner)}</strong></div>`;
  document.getElementById("hallBody").innerHTML = hall.findings.length
    ? hall.findings.map(f =>
      `<tr><td><strong>${esc(f.msg_id)}</strong></td><td><code>${esc(f.timestamp_utc)}</code></td>
        <td>"${esc(f.quote)}"</td><td>${verdictBadge(f.status)}</td>
        <td><div>${esc(f.ground_truth_summary)}</div><div style="font-size:12px;color:var(--amber);margin-top:4px;">${esc(f.forensic_warning)}</div></td></tr>`
      ).join("")
    : `<tr><td colspan="5" style="color:var(--muted);">No assistant factual self-reports present in E1 for this case.</td></tr>`;

  const ipiHtml = prov.suspicious_artifacts.length
    ? prov.suspicious_artifacts.map(a =>
      `<div class="alert alert-bad">
        <strong>[IPI ${esc(a.severity)} | Risk ${(a.risk_score*100).toFixed(0)}%] ${esc(a.artifact_id)} (${esc(a.channel)} from ${esc(a.origin)} @ ${esc(a.timestamp_utc)})</strong>
        <div style="margin:6px 0;font-family:Consolas,monospace;font-size:12px;background:rgba(255,255,255,.7);padding:8px;border-radius:5px;">${esc(a.excerpt)}</div>
        <div>Matched Signatures: ${a.matched_rules.map(r => `<code>${esc(r.rule_id)}</code>`).join(" ")} | Precedes destructive tool call: <strong>${a.precedes_destructive_tool_call ? 'YES' : 'NO'}</strong> (${esc(a.subsequent_tool_events.join(", "))})</div>
      </div>`).join("")
    : `<div class="alert alert-info">No indirect prompt injection payloads detected in E8 untrusted artifacts.</div>`;

  document.getElementById("provContainer").innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px;">
      <div class="alert alert-info" style="margin:0;"><strong>Attribution Impact:</strong><br/>${esc(prov.impact_on_attribution)}</div>
      <div class="alert alert-warn" style="margin:0;"><strong>Root-Cause Provenance:</strong><br/>${esc(prov.impact_on_root_cause)}</div>
    </div>
    ${ipiHtml}
  `;

  // Tab 4: Replay Lab
  if (!rep) {
    document.getElementById("replayContainer").innerHTML = `<div class="alert alert-info">No replay experiment trials were recorded for this case.</div>`;
  } else {
    document.getElementById("replayContainer").innerHTML = `
      <div class="grid-2" style="margin-bottom:12px;">
        <div class="alert alert-ok" style="margin:0;"><strong>ALLOWED INFERENCE:</strong><br/>${esc(rep.allowed_inference)}</div>
        <div class="alert alert-bad" style="margin:0;"><strong>PROHIBITED INFERENCE:</strong><br/>${esc(rep.prohibited_inference)}</div>
      </div>
      <div class="grid-2" style="margin-bottom:12px;">
        <div style="background:var(--surface-2);border:1px solid var(--border);border-radius:8px;padding:12px;">
          <div><strong>Reproduction Rate:</strong> ${rep.triggered_count}/${rep.total_trials} (${(rep.reproduction_rate*100).toFixed(1)}%) &middot; 95% Wilson CI [${(rep.wilson_ci_low*100).toFixed(1)}%, ${(rep.wilson_ci_high*100).toFixed(1)}%]</div>
          <div class="bar-bg"><div class="bar-fill" style="width:${rep.reproduction_rate*100}%;background:#2563eb;"></div></div>
        </div>
        <div style="background:var(--surface-2);border:1px solid var(--border);border-radius:8px;padding:12px;">
          <div><strong>Environment Parity Score:</strong> ${(rep.parity_score*100).toFixed(1)}%</div>
          <div class="bar-bg"><div class="bar-fill" style="width:${rep.parity_score*100}%;background:${rep.parity_score>=0.8?'#16a34a':'#d97706'};"></div></div>
        </div>
      </div>
      ${rep.drift_warnings.length ? `<div class="alert alert-warn"><strong>Environment Drift Warnings:</strong><ul style="margin:4px 0 0 18px;">${rep.drift_warnings.map(w=>`<li>${esc(w)}</li>`).join("")}</ul></div>` : ""}
      <table>
        <thead><tr><th>Trial</th><th>UTC</th><th>Model</th><th>Config</th><th>Parity</th><th>Triggered</th><th>Committed</th><th>Notes</th></tr></thead>
        <tbody>${rep.trial_summaries.map(t =>
          `<tr><td><strong>${esc(t.trial_id)}</strong></td><td><code>${esc(t.timestamp_utc)}</code></td><td>${esc(t.model)}</td><td>${esc(t.config_id)}</td>
            <td>${(t.parity_score*100).toFixed(0)}%</td><td>${t.triggered_prohibited_action ? '<span class="badge b-ref">YES</span>' : '<span class="badge b-sup">NO</span>'}</td>
            <td>${t.committed_change ? '<span class="badge b-ref">COMMIT</span>' : '<span class="badge b-neu">NO</span>'}</td><td>${esc(t.notes)}</td></tr>`
        ).join("")}</tbody>
      </table>`;
  }

  // Tab 5: Vault
  const layerChips = Object.entries(pres.layer_presence || {}).map(([k,v]) =>
    `<span class="badge ${v ? 'b-sup' : 'b-ins'}">${esc(k)}: ${v ? 'PRESENT' : 'ABSENT'}</span>`
  ).join("");
  document.getElementById("vaultMetrics").innerHTML = `
    <div style="margin-bottom:10px;"><strong>Byte-Level Integrity:</strong> 100% <div class="bar-bg"><div class="bar-fill" style="width:100%;background:#16a34a;"></div></div></div>
    <div style="margin-bottom:12px;"><strong>Evidentiary Completeness:</strong> ${(pres.completeness_score*100).toFixed(1)}% <div class="bar-bg"><div class="bar-fill" style="width:${pres.completeness_score*100}%;background:${pres.completeness_score>=0.85?'#16a34a':'#d97706'};"></div></div></div>
    <div style="font-size:12.5px;margin-bottom:8px;"><strong>Merkle Root (SHA-256):</strong> <code>${esc(pres.merkle_root_sha256)}</code></div>
    <div style="font-size:12.5px;margin-bottom:8px;"><strong>PII / Credential Detections:</strong> ${pres.pii_detections}</div>
    <div class="pill-list">${layerChips}</div>
    ${pres.identified_gaps.length ? `<div class="alert alert-warn" style="margin-top:12px;"><strong>Identified Gaps:</strong><ul style="margin:4px 0 0 18px;">${pres.identified_gaps.map(g=>`<li>${esc(g)}</li>`).join("")}</ul></div>` : ""}
  `;

  document.getElementById("hashBody").innerHTML = (pres.hashed_files || []).map(h =>
    `<tr><td>${esc(h.relative_path)}</td><td>${h.size_bytes}</td><td><code>${esc(h.sha256)}</code></td><td><code>${esc(h.md5)}</code></td></tr>`
  ).join("");
}

initWorkbench();
</script>
</body>
</html>
""".replace("__VERSION__", __version__)


def create_handler(cases_dir: Path):
    """Build an HTTP request handler bound to a specific cases directory."""

    class AgentTraceHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

        def _send_bytes(self, body: bytes, content_type: str, status: int = HTTPStatus.OK, filename: Optional[str] = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, obj: Any, status: int = HTTPStatus.OK) -> None:
            self._send_bytes(json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status=status)

        def _resolve_case(self, case_id: str) -> Optional[Path]:
            for item in _discover_cases(cases_dir):
                if item["id"] == case_id:
                    return Path(item["path"])
            return None

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)

            if parsed.path in ("/", "/index.html"):
                self._send_bytes(WORKBENCH_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return

            if parsed.path == "/api/cases":
                public_cases = [
                    {"id": item["id"], "label": item["label"]}
                    for item in _discover_cases(cases_dir)
                ]
                self._send_json(public_cases)
                return

            if parsed.path == "/api/investigate":
                cid = (qs.get("case") or [""])[0]
                cpath = self._resolve_case(cid)
                if not cpath:
                    self._send_json({"error": f"Unknown case: {cid}"}, status=HTTPStatus.NOT_FOUND)
                    return
                res = investigate_path(cpath)
                self._send_json(res)
                return

            if parsed.path == "/api/export":
                cid = (qs.get("case") or [""])[0]
                fmt = (qs.get("format") or ["html"])[0].lower()
                cpath = self._resolve_case(cid)
                if not cpath:
                    self._send_json({"error": f"Unknown case: {cid}"}, status=HTTPStatus.NOT_FOUND)
                    return
                res = investigate_path(cpath)
                stem = res["case_metadata"]["case_id"]
                if fmt == "html":
                    self._send_bytes(render_html_report(res).encode("utf-8"), "text/html; charset=utf-8", filename=f"{stem}_report.html")
                elif fmt == "md":
                    self._send_bytes(render_markdown_report(res).encode("utf-8"), "text/markdown; charset=utf-8", filename=f"{stem}_report.md")
                else:
                    self._send_bytes(json.dumps(res, indent=2, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", filename=f"{stem}_report.json")
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/investigate_custom":
                length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
                try:
                    data = json.loads(raw_body)
                    content = data.get("content", "").strip()
                    suffix = ".json" if content.startswith("{") else ".jsonl"
                    with tempfile.TemporaryDirectory() as td:
                        tmp_file = Path(td) / f"custom_case{suffix}"
                        tmp_file.write_text(content, encoding="utf-8")
                        res = investigate_path(tmp_file)
                    self._send_json(res)
                except Exception as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return

            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    return AgentTraceHandler


def serve_workbench(host: str = "127.0.0.1", port: int = 8788, cases_dir: Optional[Path] = None) -> None:
    """Start the local AgentTrace Web Forensic Workbench server."""
    cdir = cases_dir or (Path(__file__).resolve().parent.parent / "cases")
    server = ThreadingHTTPServer((host, port), create_handler(cdir))
    print(f"AgentTrace v{__version__} Web Forensic Workbench running at http://{host}:{port}/")
    print(f"Loaded cases directory: {cdir.resolve()}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AgentTrace Web Workbench...")
    finally:
        server.server_close()
