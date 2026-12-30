"""How Strata Works interactive documentation view."""

from __future__ import annotations

import streamlit as st

from ui.shared import GUIDE_PDF_PATH


def render_how_it_works_guide() -> None:
    """Render a calm, minimalist step-by-step guide explaining Strata's workflow and internals."""
    with st.container(border=True):
        top_l, top_r = st.columns([3, 1.2], vertical_alignment="center")
        with top_l:
            st.subheader("How Strata works", anchor=False)
            st.caption(
                "A local-first Detection-as-Code workflow that turns threat intelligence reports into "
                "validated Sigma rules, SIEM queries, regression tests, and MITRE ATT&CK coverage."
            )
        with top_r:
            if GUIDE_PDF_PATH.exists():
                st.download_button(
                    label="Download full PDF guide",
                    data=GUIDE_PDF_PATH.read_bytes(),
                    file_name=GUIDE_PDF_PATH.name,
                    mime="application/pdf",
                    icon=":material/picture_as_pdf:",
                    type="primary",
                    width="stretch",
                )

    st.markdown("#### End-to-end pipeline")
    s1, s2, s3, s4 = st.columns(4)
    steps = [
        (
            s1,
            "1. Ingest & trim",
            "Paste a report URL, upload a PDF (with start/end page slicing), or paste raw notes. "
            "Trim non-behavioral noise like long hash lists before calling Vertex AI.",
        ),
        (
            s2,
            "2. Generate & self-heal",
            "Vertex AI drafts kill-chain Sigma rules in structured JSON (configurable depth & OS focus). "
            "Each rule runs through `sigma check` locally; errors are auto-repaired up to 3 attempts.",
        ),
        (
            s3,
            "3. Compile, tune & test",
            "Switch SIEM targets and compatible pipelines locally in milliseconds. Edit YAML manually, "
            "apply AI false-positive filters with diff preview & undo, and test JSON/ECS/XML logs in-process.",
        ),
        (
            s4,
            "4. Curate, lock & export",
            "Promote verified rules into your Rule library with lifecycle statuses, tag autocomplete, "
            "revision history, bulk QA tests, and filtered `.zip` / ATT&CK Navigator exports.",
        ),
    ]
    for col, heading, body in steps:
        with col.container(border=True, height="stretch"):
            st.markdown(f"**{heading}**")
            st.caption(body)

    st.markdown("#### Worked example: from report excerpt to verified alert")
    ex_col1, ex_col2 = st.columns(2, gap="medium")
    with ex_col1:
        with st.container(border=True):
            st.markdown("**1. CTI excerpt (input)**")
            st.code(
                "During discovery, the operator ran an unexpected subnet scanner\n"
                "binary (diag_tool.exe) targeting internal 10.20.0.0/16 hosts\n"
                "under a standard interactive user account.",
                language="text",
            )
            st.markdown("**2. Validated Sigma rule (`sigma check` + quality score)**")
            st.code(
                "title: Unexpected Diagnostic Subnet Scan\n"
                "id: 11111111-2222-3333-4444-555555555555\n"
                "status: experimental\n"
                "logsource:\n"
                "  category: network_connection\n"
                "  product: windows\n"
                "detection:\n"
                "  selection:\n"
                "    Image|endswith: '\\diag_tool.exe'\n"
                "    DestinationIp|cidr: '10.20.0.0/16'\n"
                "  filter_main:\n"
                "    User: 'NT AUTHORITY\\SYSTEM'\n"
                "  condition: selection and not filter_main\n"
                "level: medium",
                language="yaml",
            )
    with ex_col2:
        with st.container(border=True):
            st.markdown("**3. Local SIEM query (`sigma convert` — zero AI cost)**")
            st.code(
                '(process.executable:*\\\\diag_tool.exe AND destination.ip:"10.20.0.0/16") '
                'AND NOT (user.name:"NT AUTHORITY\\\\SYSTEM")',
                language="text",
                wrap_lines=True,
            )
            st.markdown("**4. Local `pySigma` AST dry-run input & verdict**")
            st.code(
                '[\n'
                '  {"process": {"executable": "C:\\\\Tools\\\\diag_tool.exe"},\n'
                '   "destination": {"ip": "10.20.5.42"}, "user": {"name": "CORP\\\\analyst"}},\n'
                '  {"process": {"executable": "C:\\\\Tools\\\\diag_tool.exe"},\n'
                '   "destination": {"ip": "10.20.5.42"}, "user": {"name": "NT AUTHORITY\\\\SYSTEM"}}\n'
                ']',
                language="json",
            )
            st.caption(
                "Event #1 → **Alert triggered** (`selection`: MATCH · `filter_main`: no match)  \n"
                "Event #2 → **No alert** (`selection`: MATCH · `filter_main`: MATCH)"
            )

    ref_col1, ref_col2 = st.columns([1.2, 1], gap="medium")
    with ref_col1:
        st.markdown("#### What runs locally vs. Vertex AI")
        cost_rows = [
            {"Action": "URL fetch, PDF page slicing, text upload", "Runs where": "Local", "API cost": "None"},
            {"Action": "SIEM query compilation (`sigma convert`)", "Runs where": "Local", "API cost": "None"},
            {"Action": "Schema validation & quality scoring", "Runs where": "Local", "API cost": "None"},
            {"Action": "Manual YAML editing, diffs & revision restore", "Runs where": "Local", "API cost": "None"},
            {"Action": "Dry-run & bulk library regression tests", "Runs where": "Local", "API cost": "None"},
            {"Action": "ATT&CK Navigator & `.zip` pack exports", "Runs where": "Local", "API cost": "None"},
            {"Action": "CISA KEV CVE lookup & SigmaHQ overlap check", "Runs where": "Public feeds (cached 24h)", "API cost": "Free (no key)"},
            {"Action": "VirusTotal v3 & Abuse.ch IOC enrichment", "Runs where": "Threat Intel APIs (cached 24h)", "API cost": "Free tier"},
            {"Action": "Generate detection pack (+ auto-repair)", "Runs where": "Vertex AI", "API cost": "1+ calls"},
            {"Action": "AI false-positive tuning", "Runs where": "Vertex AI", "API cost": "1+ calls"},
            {"Action": "Draft sample logs (optional helper)", "Runs where": "Vertex AI", "API cost": "1 call"},
        ]
        st.table(
            cost_rows,
            alt="Comparison table showing which Strata operations run locally at zero cost versus calling Vertex AI",
        )

    with ref_col2:
        st.markdown("#### Quality score rubric (0–100)")
        rubric_rows = [
            {"Check": "`sigma check` schema valid", "Weight": "40"},
            {"Check": "MITRE ATT&CK technique tag (`attack.tXXXX`)", "Weight": "15"},
            {"Check": "Valid UUID `id` field", "Weight": "10"},
            {"Check": "Complete `logsource` (product + category/service)", "Weight": "10"},
            {"Check": "Valid severity `level`", "Weight": "10"},
            {"Check": "Wildcard hygiene (no bare `*` / `?`)", "Weight": "10"},
            {"Check": "Documented `falsepositives`", "Weight": "5"},
        ]
        st.table(
            rubric_rows,
            alt="Sigma rule quality score breakdown totaling 100 points across seven checks",
        )

        with st.container(border=True):
            st.markdown("**Supported dry-run log formats**")
            st.markdown(
                "- Single JSON object `{...}` or JSON array `[{...}, {...}]`\n"
                "- Multi-line JSONL (one JSON event per line)\n"
                "- Elastic Common Schema (ECS) JSON (auto-mapped to Sigma fields)\n"
                "- Raw Windows Event Viewer XML (`<Event>...</Event>`)"
            )

    with st.container(border=True):
        st.markdown("#### Quick personal workflow for a new threat investigation")
        st.markdown(
            "1. **Create a project**: Click **New project** on **Projects Home** (e.g. *Gentlemen Ransomware Hunt*).\n"
            "2. **Collect multiple CTI sources**: Under **1. Sources**, add one or more URLs, sliced PDFs, or pasted notes, trim boilerplate, and pick your rule focus & target OS.\n"
            "3. **Pool & enrich intel**: Open **2. Intel & IOCs** to batch-enrich pooled CVEs (CISA KEV) and IOCs (VT + Abuse.ch), grab zero-cost IOC hunt queries, and toggle feeding enriched intel to Gemini.\n"
            "4. **Generate & Smart-Append**: Run **Generate detection pack** (or later add another report and click **Smart-append new rules** without duplicating existing coverage).\n"
            "5. **Verify & tune**: Inspect compiled SIEM queries, test JSON/XML/`.evtx` logs in **Dry-run test**, save regression fixtures, and tune with before/after YAML diffs + Undo.\n"
            "6. **Curate & track coverage**: Promote verified rules to **Rule library**, monitor blind spots & required Event IDs in **ATT&CK map**, and export `.zip` or **Git / CI** repos."
        )
