"""New Analysis view: CTI ingestion, threat intel enrichment, generation focus controls, and pack drafting."""

from __future__ import annotations

import re

import streamlit as st

import ingestion
import intel_enrichment
import sigma_engine
from ui.dialogs import show_intel_modal
from ui.shared import render_ioc_hunt_query_panel


def render_analysis_view(active_model: str) -> None:
    """Render the New analysis workspace for ingesting CTI, enriching IOCs/CVEs, and generating a pack."""
    with st.container(border=True):
        st.markdown("**1. Choose a threat report source**")
        tab_url, tab_upload, tab_paste = st.tabs(["URL", "Upload file", "Paste or sample"])

        with tab_url:
            url_col, btn_col = st.columns([4, 1], vertical_alignment="bottom")
            with url_col:
                url_input = st.text_input(
                    "Threat report URL",
                    placeholder="https://thedfirreport.com/...",
                    label_visibility="collapsed",
                )
            with btn_col:
                fetch_clicked = st.button(
                    "Fetch",
                    icon=":material/download:",
                    width="stretch",
                    disabled=not url_input.strip(),
                )
            if fetch_clicked:
                with st.spinner("Downloading and extracting article text..."):
                    text, status_msg = ingestion.extract_from_url(url_input)
                    if text:
                        st.session_state["cti_text"] = text
                        st.session_state["source_label"] = url_input.strip()
                        st.success(f"Extracted {len(text):,} characters.", icon=":material/check_circle:")
                    else:
                        st.error(status_msg, icon=":material/error:")

        with tab_upload:
            uploaded_file = st.file_uploader(
                "Upload a PDF, TXT, or Markdown threat report",
                type=["pdf", "txt", "md"],
                label_visibility="collapsed",
            )
            if uploaded_file is not None:
                raw_bytes = uploaded_file.getvalue()
                if uploaded_file.name.lower().endswith(".pdf"):
                    total_pages = ingestion.get_pdf_page_count(raw_bytes)
                    if st.session_state["last_uploaded"] != uploaded_file.name:
                        extracted, page_count = ingestion.extract_from_pdf(raw_bytes)
                        st.session_state["cti_text"] = extracted
                        st.session_state["source_label"] = uploaded_file.name
                        st.session_state["last_uploaded"] = uploaded_file.name
                        st.success(
                            f"Extracted {len(extracted):,} characters from {page_count} page(s).",
                            icon=":material/check_circle:",
                        )
                    if total_pages > 1:
                        p1, p2, p3 = st.columns([1, 1, 1.4], vertical_alignment="bottom")
                        with p1:
                            start_p = st.number_input("Start page", min_value=1, max_value=total_pages, value=1, step=1)
                        with p2:
                            end_p = st.number_input(
                                "End page", min_value=1, max_value=total_pages, value=total_pages, step=1
                            )
                        with p3:
                            if st.button("Extract page range", width="stretch"):
                                if start_p > end_p:
                                    st.error("Start page must be less than or equal to end page.")
                                else:
                                    sliced, _ = ingestion.extract_from_pdf(
                                        raw_bytes, start_page=int(start_p), end_page=int(end_p)
                                    )
                                    st.session_state["cti_text"] = sliced
                                    st.session_state["source_label"] = f"{uploaded_file.name} (pp. {start_p}-{end_p})"
                                    st.success(
                                        f"Extracted pages {start_p}–{end_p} ({len(sliced):,} characters).",
                                        icon=":material/check_circle:",
                                    )
                elif st.session_state["last_uploaded"] != uploaded_file.name:
                    extracted = ingestion.extract_from_text_bytes(raw_bytes)
                    st.session_state["cti_text"] = extracted
                    st.session_state["source_label"] = uploaded_file.name
                    st.session_state["last_uploaded"] = uploaded_file.name
                    st.success(
                        f"Loaded `{uploaded_file.name}` ({len(extracted):,} characters).",
                        icon=":material/check_circle:",
                    )

        with tab_paste:
            st.caption("Paste report text directly below, or load the built-in 4-stage sample intrusion.")
            if st.button("Load sample intrusion report", icon=":material/description:"):
                st.session_state["cti_text"] = ingestion.SAMPLE_REPORT
                st.session_state["source_label"] = "Sample intrusion demo"
                st.success("Loaded sample intrusion report.", icon=":material/check_circle:")

    with st.container(border=True):
        st.markdown("**2. Review text and generate detection pack**")
        if "_pending_cti_append" in st.session_state:
            append_block = st.session_state.pop("_pending_cti_append")
            current_txt = st.session_state.get("cti_text", "").rstrip()
            st.session_state["cti_text"] = f"{current_txt}\n\n{append_block}" if current_txt else append_block

        cti_ready = st.text_area(
            "Report text ready for analysis",
            key="cti_text",
            height=220,
            label_visibility="collapsed",
            placeholder="Paste threat intelligence notes or load a source above...",
        )

        # --- Compact Threat Intel Enrichment Bar (CISA KEV · VirusTotal · Abuse.ch) ---
        extracted_iocs = intel_enrichment.extract_iocs(cti_ready)
        all_hashes = extracted_iocs["sha256"] + extracted_iocs["sha1"] + extracted_iocs["md5"]
        inspectable_iocs: list[tuple[str, str]] = (
            [(h, intel_enrichment.classify_indicator(h)) for h in all_hashes]
            + [(ip, "ipv4") for ip in extracted_iocs["ipv4"]]
            + [(d, "domain") for d in extracted_iocs["domains"]]
            + [(u, "url") for u in extracted_iocs["urls"]]
        )
        counts_parts = []
        if extracted_iocs["cves"]:
            counts_parts.append(f"{len(extracted_iocs['cves'])} CVE(s)")
        if all_hashes:
            counts_parts.append(f"{len(all_hashes)} hash(es)")
        if extracted_iocs["ipv4"]:
            counts_parts.append(f"{len(extracted_iocs['ipv4'])} IP(s)")
        if extracted_iocs["domains"]:
            counts_parts.append(f"{len(extracted_iocs['domains'])} domain(s)")
        if extracted_iocs["urls"]:
            counts_parts.append(f"{len(extracted_iocs['urls'])} URL(s)")
        enrich_label = (
            f"Threat intel enrichment ({' · '.join(counts_parts)})"
            if counts_parts
            else "Threat intel enrichment (CISA KEV · VirusTotal · Abuse.ch)"
        )

        with st.expander(enrich_label, expanded=False):
            b_c1, b_c2 = st.columns([1.2, 2.8], vertical_alignment="bottom")
            with b_c1:
                vt_cap = st.number_input(
                    "VT live cap / click",
                    min_value=1,
                    max_value=4,
                    value=3,
                    step=1,
                    key="batch_vt_cap_input",
                    help="Limits live VirusTotal calls per click (free tier is 4/min). Cached results are always free.",
                )
            with b_c2:
                if st.button(
                    "Batch enrich report IOCs & CVEs",
                    icon=":material/bolt:",
                    type="primary",
                    width="stretch",
                    disabled=not (extracted_iocs["cves"] or inspectable_iocs),
                    key="batch_enrich_btn",
                ):
                    with st.spinner("Enriching CVEs (CISA KEV) and top IOCs (Abuse.ch + VirusTotal)..."):
                        batch_res = intel_enrichment.batch_enrich_report(
                            cti_ready, max_vt_live=int(vt_cap), max_abusech=10
                        )
                        st.session_state["batch_enrichment"] = batch_res
                        if batch_res["cves"]:
                            st.session_state["kev_results"] = batch_res["cves"]
                            st.session_state["kev_status"] = batch_res["kev_status"]

            batch_data = st.session_state.get("batch_enrichment")
            if batch_data and batch_data.get("iocs"):
                st.caption(
                    f"Enriched {len(batch_data['iocs'])}/{batch_data['total_extracted']} extracted IOC(s) · "
                    f"VT live: {batch_data['vt_live_used']} · VT cached: {batch_data['vt_cached_used']}"
                    + (" · VT rate limit hit (429)" if batch_data.get("vt_rate_limited") else "")
                )
                batch_rows = [
                    {
                        "Type": row["ioc_type"].upper(),
                        "Indicator": row["indicator"],
                        "VirusTotal": row["vt_score"],
                        "Verdict": row["vt_verdict"],
                        "Abuse.ch": row["abusech"],
                        "PE OriginalFileName": row["original_filename"],
                    }
                    for row in batch_data["iocs"]
                ]
                st.dataframe(
                    batch_rows,
                    width="stretch",
                    hide_index=True,
                    alt="Batch threat intelligence enrichment summary across VirusTotal and Abuse.ch",
                )
                summary_prompt_block = intel_enrichment.format_batch_enrichment_for_prompt(batch_data)
                if summary_prompt_block:
                    if st.button(
                        "Append all enriched findings to report",
                        icon=":material/add_notes:",
                        key="append_batch_intel_btn",
                    ):
                        st.session_state["_pending_cti_append"] = summary_prompt_block
                        st.rerun()

            kev_c1, kev_c2 = st.columns([3, 1.3], vertical_alignment="bottom")
            with kev_c1:
                cve_default = ", ".join(extracted_iocs["cves"])
                cve_input = st.text_input(
                    "CVEs to check against CISA KEV (free, no API key)",
                    value=cve_default,
                    placeholder="e.g. CVE-2025-55182, CVE-2023-22527",
                    key="enrich_cve_input",
                )
            with kev_c2:
                if st.button(
                    "Check CISA KEV",
                    icon=":material/security:",
                    width="stretch",
                    disabled=not cve_input.strip(),
                    key="check_kev_btn",
                ):
                    cve_list = [c.strip() for c in re.split(r"[\s,;]+", cve_input) if c.strip()]
                    with st.spinner("Checking CISA Known Exploited Vulnerabilities catalog..."):
                        kev_res, kev_msg = intel_enrichment.lookup_cisa_kev(cve_list)
                        st.session_state["kev_results"] = kev_res
                        st.session_state["kev_status"] = kev_msg

            if st.session_state.get("kev_results"):
                kev_rows = [
                    {
                        "CVE": item["cve_id"],
                        "CISA KEV": "Exploited (KEV)" if item["in_kev"] else "Not in KEV",
                        "Vendor / Product": (
                            f"{item['vendor']} · {item['product']}" if item["in_kev"] else "—"
                        ),
                        "Vulnerability": item["name"],
                        "Ransomware": item["ransomware_use"],
                        "Due date": item["due_date"],
                    }
                    for item in st.session_state["kev_results"]
                ]
                st.dataframe(
                    kev_rows,
                    width="stretch",
                    hide_index=True,
                    alt="CISA Known Exploited Vulnerabilities lookup results for detected CVEs",
                )
                if any(item["in_kev"] for item in st.session_state["kev_results"]):
                    if st.button("Append KEV findings to report", icon=":material/add_notes:", key="append_kev_btn"):
                        st.session_state["_pending_cti_append"] = intel_enrichment.format_enrichment_for_prompt(
                            kev_entries=st.session_state["kev_results"]
                        )
                        st.rerun()
            elif st.session_state.get("kev_status") and "Failed" in str(st.session_state["kev_status"]):
                st.error(st.session_state["kev_status"], icon=":material/error:")

            ioc_c1, ioc_c2 = st.columns([3, 1.3], vertical_alignment="bottom")
            with ioc_c1:
                if inspectable_iocs:
                    ioc_labels = [f"[{kind.upper()}] {val}" for val, kind in inspectable_iocs]
                    chosen_ioc_idx = st.selectbox(
                        "Extracted IOC to inspect (VirusTotal & Abuse.ch)",
                        options=range(len(inspectable_iocs)),
                        format_func=lambda i: ioc_labels[i],
                        key="enrich_ioc_select",
                    )
                    target_ioc_val, target_ioc_kind = inspectable_iocs[chosen_ioc_idx]
                else:
                    manual_ioc = st.text_input(
                        "IOC to inspect (hash, IPv4, domain, or URL)",
                        placeholder="Paste a SHA-256, MD5, IP, domain, or URL...",
                        key="enrich_manual_ioc",
                    )
                    target_ioc_val = manual_ioc.strip()
                    target_ioc_kind = (
                        intel_enrichment.classify_indicator(target_ioc_val) if target_ioc_val else "unknown"
                    )
            with ioc_c2:
                if st.button(
                    "Open VT view",
                    icon=":material/travel_explore:",
                    type="primary",
                    width="stretch",
                    disabled=not target_ioc_val,
                    key="open_vt_modal_btn",
                ):
                    show_intel_modal(target_ioc_val, target_ioc_kind)

            render_ioc_hunt_query_panel(
                extracted_iocs,
                key_prefix="new_analysis",
                default_format="lucene",
            )

        # --- Compact Generation Controls (Rule Focus & Target Environment) ---
        opt_c1, opt_c2 = st.columns(2)
        with opt_c1:
            rule_depth = st.selectbox(
                "Rule focus",
                options=list(sigma_engine.RULE_DEPTH_PRESETS.keys()),
                index=0,
                key="gen_rule_depth",
                help="Controls how many kill-chain Sigma rules Gemini drafts from this report.",
            )
        with opt_c2:
            target_env = st.selectbox(
                "Target environment",
                options=sigma_engine.TARGET_ENV_OPTIONS,
                index=0,
                key="gen_target_env",
                help="Optional OS or logsource focus hint (e.g. Windows Sysmon, Linux auditd, Cloud/SaaS).",
            )

        info_col, action_col = st.columns([2.5, 1.5], vertical_alignment="center")
        with info_col:
            est_tokens = len(cti_ready) // 4
            st.caption(
                f"Source: `{st.session_state['source_label']}` · "
                f"{len(cti_ready):,} chars (~{est_tokens:,} tokens) · Model: `{active_model}`"
            )
        with action_col:
            generate_clicked = st.button(
                "Generate detection pack",
                icon=":material/auto_awesome:",
                type="primary",
                width="stretch",
                disabled=not cti_ready.strip(),
            )

        if generate_clicked:
            with st.status("Generating and validating Sigma rules...", expanded=True) as status:
                pkg_result, gen_err = sigma_engine.generate_kill_chain_package(
                    cti_ready,
                    st.session_state["source_label"],
                    on_status=status.write,
                    rule_depth=rule_depth,
                    target_env=target_env,
                    model_name=active_model,
                )
                if pkg_result:
                    if st.session_state.get("kev_results"):
                        pkg_result.enriched_cves = list(st.session_state["kev_results"])
                    batch_state = st.session_state.get("batch_enrichment")
                    if batch_state and batch_state.get("iocs"):
                        pkg_result.enriched_iocs = [
                            {
                                "indicator": row["indicator"],
                                "ioc_type": row["ioc_type"],
                                "vt_score": row["vt_score"],
                                "vt_verdict": row["vt_verdict"],
                                "abusech": row["abusech"],
                                "original_filename": row["original_filename"],
                                "vt_gui_url": row.get("vt_gui_url", ""),
                            }
                            for row in batch_state["iocs"]
                        ]
                    sigma_engine.save_package_to_disk(pkg_result)
                    st.session_state["last_pkg"] = pkg_result
                    st.session_state["_pending_view"] = "Detection pack"
                    status.update(
                        label=f"Generated {len(pkg_result.rules)} validated Sigma rules.",
                        state="complete",
                        expanded=False,
                    )
                    st.rerun()
                else:
                    status.update(label="Generation failed.", state="error")
                    st.error(gen_err, icon=":material/error:")
