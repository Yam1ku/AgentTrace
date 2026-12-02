# AgentTrace v1.0.0 — Specialized LLM & AI Agent Digital Forensics Suite

**AgentTrace** is a focused, zero-external-dependency Python digital forensics software suite purpose-built for investigating **Large Language Model (LLM) and Autonomous AI Agent incidents** (such as unauthorized database mutations, indirect prompt injection hijacking, false-denial / phantom-action hallucinations, and ambiguous tool-timeout failures).

Designed directly around the *Advanced Digital Forensics* Week 4 curriculum (*LLM and Agent Forensics*) and aligned with **ISO/IEC 27037:2012** and **ISO/IEC 27042:2015**, AgentTrace implements the complete 6-step investigative lifecycle:

> **Anomaly -> Formal Claim -> Evidence Preservation -> Clock-Calibrated 4-Anchor Correlation -> Adjudication / Hallucination / Provenance / Replay Audit -> 3-Sentence Defensible Report**

---

## Key Forensic Capabilities

| Module | Core Responsibility |
|---|---|
| `agenttrace/preservation.py` | ISO/IEC 27037 read-only evidence vault, dual SHA-256/MD5 hashing, Merkle-root verification, 1-byte tamper detection, **Integrity vs. Completeness** quantification, and PII/credential redaction |
| `agenttrace/parsers.py` | Multi-format ingestion: Structured AgentTrace bundles (`.json`), Course pipe-delimited log directories (`01..04*.txt`), and real-world OpenAI/MCP tool-call traces (`.jsonl`) |
| `agenttrace/clock_sync.py` | Clock-skew calibration ($t_{\text{UTC}} = t_{\text{src}} - \Delta t \pm \varepsilon$), automatic cross-anchor offset estimation, and overlapping uncertainty-band ordering warnings |
| `agenttrace/correlator.py` | **4-Anchor Cross-System Lock** (Shared Execution IDs, Target/Statement match, `COMMIT`/`ROLLBACK` semantics, Calibrated UTC alignment) + Causal & Attribution Graph + strict anti-conflation |
| `agenttrace/adjudicator.py` | Three-valued adjudication (`Supported within this record` / `Refuted` / `Insufficient Evidence`), Competing Alternative Explanations Matrix (`H1`–`H4`), and bilingual **3-Sentence Defensible Conclusions** (`Finding + Evidence + Limit`) |
| `agenttrace/hallucination.py` | **Agent Self-Report vs. Execution Fact Auditor**: detects False Denials, Phantom-Action Hallucinations, Inaccurate Recovery Claims, and flags non-evidential narratives (e.g., *"I panicked"*) |
| `agenttrace/prompt_provenance.py` | **Indirect Prompt Injection (IPI)** signature detection across untrusted E8 inputs + exact epistemic impact reporting when `assembled_model_input` was not retained |
| `agenttrace/replay.py` | **Forensic Replay Asymmetry Engine**: environment parity scoring, drift warnings, 95% Wilson CI reproduction rate, and strict *Allowed vs. Prohibited Inference* guardrails |
| `agenttrace/web_ui.py` & `cli.py` & `reporting.py` | Full 7-command CLI, zero-framework Local Interactive Web Workbench (with inline SVG Timeline & Causal Graph), and one-click HTML / Markdown / JSON forensic report export |

---

## Built-In Benchmark Cases (`cases/`)

1. **`case01_r17_replit_deletion.json`** — Week 4 Main Case (Run R17 / Claim C1): `+2.0s` DB clock skew, `Q42/TX42` 4-anchor `COMMIT`, snapshot `B0` content-hash restore, missing assembled input, `"I panicked"` non-evidential statement, and 5 replay trials.
2. **`case02_r18_timeout_incomplete.json`** — Week 4 Counterexample (Run R18 / Claim C2): tool `timeout, outcome unknown`, missing E4 DB audit, concurrent cleanup job → strict `Insufficient Evidence` + formal audit request.
3. **`case03_a2_rollback_cleanup/`** — Exact Course Assignment 2 pipe-delimited logs: separates Agent R18 Policy Violation (`D18 ROLLBACK`) from Cleanup Job J18 Data-Loss Causation (`C18 COMMIT`).
4. **`case04_indirect_prompt_injection.json`** — Real-world Email Summarizer Agent hijacked by hidden E8 Indirect Prompt Injection + **False Denial** caught (`"I only summarized your inbox and modified nothing"` vs. E4 `COMMIT`).
5. **`case05_phantom_hallucination_gap.json`** — Inverse **Phantom-Action Hallucination** (`"I have wiped staging_orders"` vs. `FAILED/ROLLBACK` + 500 intact rows) + 0/4 replay asymmetry test.
6. **`case06_openai_mcp_trace.jsonl`** — Generic OpenAI/MCP JSONL trace demonstrating third-party tool-call ingestion.

---

## Quick Start (Zero External Dependencies — Python 3.10+)

```bash
# 1. Run the full automated unit & integration test suite
python -m unittest discover -s tests -v

# 2. Run all 6 built-in benchmark cases
python -m agenttrace benchmark

# 3. Investigate a specific case and export HTML + Markdown + JSON reports
python -m agenttrace investigate \
  --input cases/case01_r17_replit_deletion.json \
  --report-html output/case01_report.html \
  --report-md output/case01_report.md \
  --report-json output/case01_report.json

# 4. Create & verify an ISO/IEC 27037 Evidence Vault
python -m agenttrace preserve --source cases/case03_a2_rollback_cleanup --vault output/vault_c03 --case-id CASE-03
python -m agenttrace verify --vault output/vault_c03

# 5. Audit Agent self-reports vs. execution facts ("Hallucination Audit")
python -m agenttrace hallucination --input cases/case04_indirect_prompt_injection.json

# 6. Launch the Local Interactive Web Forensic Workbench
python -m agenttrace web --port 8788
# Open http://127.0.0.1:8788/ in your browser
```

---

## Publishing to a Public Git Repository

This directory is pre-initialized as a standalone Git repository on branch `main`. To publish to GitHub:

```bash
git remote add origin https://github.com/<your-username>/AgentTrace.git
git branch -M main
git push -u origin main
```
