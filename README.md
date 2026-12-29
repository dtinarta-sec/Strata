# Strata

**Strata** is a minimalist, local-first **Detection Engineering & Threat Hunting Workbench** built with Streamlit, Google Vertex AI (`gemini-3.8-flash` / `gemini-3.1-pro-preview`), `sigma-cli`, and `pySigma`. It transforms raw Cyber Threat Intelligence (CTI) reports into schema-validated, multi-stage kill-chain **Sigma detection packs**, side-by-side **Multi-SIEM queries**, an interactive **MITRE ATT&CK coverage heatmap**, **local JSON/XML/`.evtx` dry-run & regression tests**, and **push-ready Detection-as-Code Git/CI repositories**.

---

## Key Capabilities

- **Multi-Source CTI Ingestion** ([ingestion.py](ingestion.py)):
  - Scrape public threat intelligence write-ups via `trafilatura` (`http://` / `https://` validation + private IP guardrails).
  - Extract multi-page CISA advisories and vendor PDFs via `pymupdf` with interactive **Start/End page-range slicing**.
  - Upload `.txt` / `.md` files, paste raw notes, or load a built-in 4-stage sample intrusion report.
- **Threat Intelligence Enrichment & SigmaHQ Overlap** ([intel_enrichment.py](intel_enrichment.py)):
  - Auto-extracts and refangs CVEs, SHA-256/SHA-1/MD5 hashes, public IPv4s, domains, and URLs.
  - **CISA KEV** (free, no API key) & **SigmaHQ/sigma community overlap** (free, 24h local cache, inline YAML preview).
  - **VirusTotal v3 & Abuse.ch** (`VT_API_KEY`, `ABUSECH_API_KEY`): VirusTotal-style modal (`Detection`, `Details`, `Behavior` + Abuse.ch MalwareBazaar/ThreatFox/URLhaus), quota-safe **Batch enrich**, persisted **Intel & IOCs** tab, and zero-AI-cost **IOC Hunting Query Generator** (`Lucene`, `ES|QL`, `Splunk SPL`, `Sentinel KQL`).
  - **Atomic Red Team Test Lookup** (no API key, 24h local cache): fetches read-only official `redcanaryco/atomic-red-team` test descriptions, platforms, executor info, and GitHub links per ATT&CK technique (with automatic ATT&CK v20.1 → Atomic ID fallback).
- **Configurable Kill-Chain Generation, Self-Healing & Model Switching** ([sigma_engine.py](sigma_engine.py)):
  - Switch Vertex AI models live in the sidebar (`gemini-3.8-flash`, `gemini-3.1-pro-preview`, `gemini-2.5-pro`, or any custom GCP Model Garden ID).
  - Configure **Rule focus** (`Auto 3–5`, `Focused 1–2`, `Deep 5–8`) and **Target environment** (`Auto-detect`, `Windows`, `Linux`, `Cloud / SaaS`, `Network / Proxy`).
  - Runs `sigma check --fail-on-error` locally with a 3-attempt **self-healing repair loop**, ATT&CK v20.1 tag normalization, and SigmaHQ quality scoring (`0–100` / `A–F`).
- **Multi-SIEM Side-by-Side Query Preview (Zero API Cost)** ([sigma_engine.py](sigma_engine.py), [ui/shared.py](ui/shared.py)):
  - Auto-discovers installed `sigma-cli` targets (`lucene`, `splunk`, `esql`, `eql`, `splunk_spl2`, `elastalert`, plus any extra `pySigma-backend-*` plugins) and authoritatively filters compatible pipelines per target.
  - Compare compiled queries side-by-side across multiple SIEM targets simultaneously with wrapped lines and `@st.cache_data` caching.
- **Built-in Interactive MITRE ATT&CK Coverage Heatmap & Telemetry Readiness Checklist** ([ui/attack_map_view.py](ui/attack_map_view.py)):
  - Interactive Apache ECharts kill-chain tactic bar chart, Tactic × Technique coverage heatmap (with click-to-drilldown), blind-spot tactic gap badges, and Navigator v4.5 `.json` export scoped to **Rule library (Production)**, **Rule library (All)**, **All saved packs**, or **Combined**.
  - **Telemetry readiness** tab summarizing required SIEM logsources, Sysmon/Windows Event IDs (including explicit `EventID` values parsed from rule YAML), audit policy prerequisites, and downloadable Markdown checklist.
- **Local `pySigma` AST Dry-Run, Windows `.evtx` Upload & Regression QA** ([dry_run.py](dry_run.py), [ui/dry_run_widgets.py](ui/dry_run_widgets.py)):
  - Evaluates **JSON**, **JSONL**, **ECS-normalized logs**, **Windows Event Viewer XML**, and binary **Windows `.evtx` files** (native `wevtutil` on Windows + pure-Python `python-evtx` cross-platform fallback, with Event ID filtering and event caps) 100% offline—zero telemetry leaves your machine.
  - Save attack/benign events as regression fixtures; edits and tuning automatically re-verify fixtures and show unified **Before/After YAML diffs** with one-click **Undo**.
- **Personal Rule Library & Detection-as-Code Git / CI Export** ([rule_library.py](rule_library.py), [ui/library_view.py](ui/library_view.py)):
  - Promote pack rules (with duplicate detection and fixture copying), import `.yml` files, or author new rules under `output/rule_library/`.
  - Inline-editable color-coded lifecycle statuses (`Draft`, `Tested`, `Production`, `Archived`), persistent custom tag autocomplete (`tags.json`), bulk actions (status/tags/delete), 10-snapshot revision history with diff & restore, one-click local **Run all tests**, and **Git / CI export** bundling `rules/`, `tests/`, `queries/<siem>/`, `scripts/run_regression.py`, `.github/workflows/sigma-ci.yml`, and `attack_navigator_layer.json`.

---

## Project Structure

| File / Path | Responsibility |
| --- | --- |
| `app.py` | Thin Streamlit 1.68 orchestrator (sidebar SIEM/model/history controls & 5-view router). |
| `ui/` | Modular UI package: `analysis_view.py`, `pack_view.py`, `library_view.py`, `attack_map_view.py`, `guide_view.py`, `dialogs.py`, `dry_run_widgets.py`, `shared.py`. |
| `sigma_engine.py` | Vertex AI generation/repair/tuning, `sigma-cli` check/convert/pipeline discovery, ATT&CK v20.1 tag normalization & coverage analytics, YAML diffing, quality scoring, Navigator v4.5 & ZIP builders. |
| `dry_run.py` | Deterministic `pySigma` AST evaluator, JSON/ECS/XML/`.evtx` log parsers, regression fixtures, and optional AI sample log generator. |
| `rule_library.py` | Personal Rule Library storage (`output/rule_library/`), revision history, persistent tag autocomplete (`tags.json`), bulk actions, bulk regression tests, and Git / CI repository export. |
| `intel_enrichment.py` | IOC/CVE refanging & extraction, 24h disk-cached CISA KEV, VirusTotal v3, Abuse.ch, quota-safe batch enrichment, and SigmaHQ overlap search. |
| `ingestion.py` | URL scraping (`trafilatura`), PDF page-range extraction (`pymupdf`), text decoding, and `SAMPLE_REPORT`. |
| `.streamlit/config.toml` | Minimalist calm dark theme (`Inter` + `JetBrains Mono`, zero custom CSS). |
| `.github/workflows/ci.yml` | GitHub Actions workflow running unit & Streamlit `AppTest` UI tests on every push/PR. |
| `tests/` | Automated unit and UI test suite (`test_ingestion.py`, `test_intel_enrichment.py`, `test_dry_run.py`, `test_sigma_engine.py`, `test_rule_library.py`, `test_app_ui.py`). |

---

## Quick Start

### Prerequisites

- Python 3.11+
- A Google Cloud project with **Vertex AI API** enabled and Application Default Credentials configured (`gcloud auth application-default login` or `GOOGLE_APPLICATION_CREDENTIALS`).

### 1. Create a Virtual Environment & Install Dependencies

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install --upgrade pip
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Configure `.env`

Copy `.env.example` to `.env` (gitignored by default) and fill in your GCP project ID:

```powershell
copy .env.example .env
```

```env
GCP_PROJECT_ID=your-gcp-project-id
GCP_LOCATION=global
# Optional override (defaults to gemini-3.8-flash; also switchable live in the sidebar)
# VERTEX_MODEL=gemini-3.8-flash
# Optional Threat Intel keys (CISA KEV and SigmaHQ work without any key)
VT_API_KEY=
ABUSECH_API_KEY=
```

### 3. Launch Strata

```powershell
.\venv\Scripts\streamlit.exe run app.py
```

Or on Windows, double-click `start_ui.bat`.

### 4. Run Automated Tests (Zero API Cost)

```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## Security & Privacy Notes

- **Secrets Hygiene**: `.env`, `.env.*` (except `.env.example`), `.streamlit/secrets.toml`, and `output/` are excluded via `.gitignore`.
- **Zero-Telemetry-Leak Testing**: All dry-run evaluations (including `.evtx` files), regression tests, ATT&CK coverage analytics, and SIEM query compilations run 100% locally.
