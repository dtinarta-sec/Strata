"""Modal dialogs for saving/importing library rules and inspecting Threat Intel IOCs."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

import dry_run
import intel_enrichment
import projects
import rule_library
import sigma_engine
from ui.shared import format_status_label, rehydrate_package, vt_verdict_color


@st.dialog("Create new project", width="small")
def show_create_project_dialog() -> None:
    """Create a new multi-source detection engineering project and open it straight to Sources."""
    st.caption("Group multiple CTI reports, PDFs, notes, IOCs, and Sigma detections into one workspace.")
    proj_name = st.text_input(
        "Project name",
        placeholder="e.g. Gentlemen Ransomware Hunt, CVE-2026-142748 Triage",
        key="new_proj_name_input",
    )
    proj_desc = st.text_area(
        "Short description (optional)",
        height=80,
        placeholder="Brief goal, threat actor, or sprint focus...",
        key="new_proj_desc_input",
    )
    if st.button(
        "Create project",
        icon=":material/create_new_folder:",
        type="primary",
        width="stretch",
        disabled=not proj_name.strip(),
        key="confirm_create_proj_btn",
    ):
        created = projects.create_project(proj_name.strip(), proj_desc.strip())
        st.session_state["last_pkg"] = created
        st.session_state["_pending_view"] = "Projects"
        st.session_state["_pending_project_tab"] = "1. Sources"
        st.rerun()


@st.dialog("Save rule to library", width="medium")
def show_save_to_library_dialog(source_campaign: str, rule: sigma_engine.SigmaRuleItem) -> None:
    """Promote a Detection pack rule into the personal Rule library with duplicate detection."""
    dup = rule_library.find_duplicate_rule(rule.rule_slug, rule.sigma_rule_yaml)
    mode = "create"
    target_id: str | None = None

    st.caption(f"Source campaign: `{source_campaign}` · Rule: `{rule.rule_slug}.yml`")
    if dup is not None:
        st.warning(
            f"Already in library: **{dup.title}** (`{dup.library_id}`, Status: `{dup.status}`, updated `{dup.updated_at}`).",
            icon=":material/warning:",
        )
        choice = st.segmented_control(
            "Duplicate handling",
            options=["Update existing", "Save as new copy"],
            default="Update existing",
            key=f"lib_dup_choice_{rule.rule_slug}",
        )
        if (choice or "Update existing") == "Update existing":
            mode = "update"
            target_id = dup.library_id
        else:
            mode = "copy"

    default_status = dup.status if (dup is not None and mode == "update") else "Draft"
    status_choice = st.selectbox(
        "Lifecycle status",
        options=rule_library.RULE_STATUSES,
        index=rule_library.RULE_STATUSES.index(default_status) if default_status in rule_library.RULE_STATUSES else 0,
        format_func=format_status_label,
        key=f"lib_save_status_{rule.rule_slug}",
    )

    default_tags = list(dup.custom_tags) if (dup is not None and mode == "update") else []
    saved_tag_options = sorted(set(rule_library.load_saved_tags()) | set(default_tags))
    selected_tags = st.multiselect(
        "Custom tags",
        options=saved_tag_options,
        default=default_tags,
        accept_new_options=True,
        filter_mode="fuzzy",
        placeholder="Type to search saved tags or press Enter to add a new tag...",
        key=f"lib_save_tags_{rule.rule_slug}",
    )
    notes_val = st.text_area(
        "Analyst notes (optional)",
        value=(dup.notes if (dup is not None and mode == "update") else ""),
        height=90,
        placeholder="e.g. Verified against Win11 Sysmon 15; watch for backup agents.",
        key=f"lib_save_notes_{rule.rule_slug}",
    )

    camp_fix = dry_run.load_rule_fixture(source_campaign, rule.rule_slug)
    if camp_fix is not None:
        st.caption(
            f"Saved regression fixture ({len(camp_fix.attack_events)} attack · {len(camp_fix.benign_events)} benign) "
            "will be copied into the Rule library automatically."
        )

    if st.button("Save to rule library", icon=":material/bookmark_add:", type="primary", width="stretch"):
        saved = rule_library.promote_pack_rule_to_library(
            rule=rule,
            source_campaign=source_campaign,
            status=status_choice,
            custom_tags=rule_library.normalize_tags(selected_tags),
            notes=notes_val,
            mode=mode,
            target_library_id=target_id,
        )
        action_verb = "Updated" if mode == "update" else "Saved"
        st.session_state["tune_notice"] = (
            f"{action_verb} **{saved.title}** (`{saved.library_id}`) in your Rule library."
        )
        st.rerun()


@st.dialog("Import or create Sigma rule", width="large")
def show_import_rule_dialog() -> None:
    """Import an existing `.yml` Sigma rule or author a new rule directly in the Rule library."""
    saved_tag_options = rule_library.load_saved_tags()
    tab_up, tab_new = st.tabs(["Upload .yml file", "Write or paste YAML"])

    with tab_up:
        up_file = st.file_uploader(
            "Upload a Sigma YAML rule (.yml / .yaml)",
            type=["yml", "yaml"],
            label_visibility="collapsed",
            key="lib_import_uploader",
        )
        up_status = st.selectbox(
            "Lifecycle status",
            rule_library.RULE_STATUSES,
            index=0,
            format_func=format_status_label,
            key="lib_up_status",
        )
        up_tags = st.multiselect(
            "Custom tags",
            options=saved_tag_options,
            accept_new_options=True,
            filter_mode="fuzzy",
            placeholder="Select saved tags or type a new tag and press Enter...",
            key="lib_up_tags",
        )
        up_notes = st.text_area(
            "Analyst notes (optional)",
            height=80,
            placeholder="Origin, tuning context, or SIEM deployment notes...",
            key="lib_up_notes",
        )
        if st.button(
            "Validate & import file",
            icon=":material/upload:",
            type="primary",
            disabled=up_file is None,
            key="lib_import_file_btn",
        ):
            assert up_file is not None
            raw_yaml = up_file.getvalue().decode("utf-8", errors="replace")
            slug_hint = Path(up_file.name).stem
            created, err = rule_library.import_yaml_to_library(
                raw_yaml=raw_yaml,
                rule_slug=slug_hint,
                source_label=f"Imported ({up_file.name})",
                status=up_status,
                custom_tags=rule_library.normalize_tags(up_tags),
                notes=up_notes,
            )
            if created:
                st.session_state["lib_notice"] = (
                    f"Imported **{created.title}** (`{created.library_id}`) into your Rule library."
                )
                st.session_state["_pending_lib_select"] = created.library_id
                st.rerun()
            else:
                st.error(err, icon=":material/error:")

    with tab_new:
        st.session_state.setdefault("_blank_sigma_draft", rule_library.make_blank_sigma_template())
        new_yaml = st.text_area(
            "Sigma rule YAML",
            key="_blank_sigma_draft",
            height=260,
            label_visibility="collapsed",
        )
        m1, m2 = st.columns(2)
        with m1:
            new_status = st.selectbox(
                "Lifecycle status",
                rule_library.RULE_STATUSES,
                index=0,
                format_func=format_status_label,
                key="lib_new_status",
            )
        with m2:
            new_tags = st.multiselect(
                "Custom tags",
                options=saved_tag_options,
                accept_new_options=True,
                filter_mode="fuzzy",
                placeholder="Select saved tags or type a new tag and press Enter...",
                key="lib_new_tags",
            )
        new_notes = st.text_area(
            "Analyst notes (optional)",
            height=70,
            placeholder="Purpose, expected telemetry, or lab test notes...",
            key="lib_new_notes",
        )
        if st.button(
            "Validate & save new rule",
            icon=":material/check:",
            type="primary",
            disabled=not new_yaml.strip(),
            key="lib_create_new_btn",
        ):
            created, err = rule_library.import_yaml_to_library(
                raw_yaml=new_yaml,
                source_label="Manual",
                status=new_status,
                custom_tags=rule_library.normalize_tags(new_tags),
                notes=new_notes,
            )
            if created:
                st.session_state.pop("_blank_sigma_draft", None)
                st.session_state["lib_notice"] = (
                    f"Created **{created.title}** (`{created.library_id}`) in your Rule library."
                )
                st.session_state["_pending_lib_select"] = created.library_id
                st.rerun()
            else:
                st.error(err, icon=":material/error:")


@st.dialog("VirusTotal & Abuse.ch intel", width="large")
def show_intel_modal(indicator: str, ioc_type: str | None = None) -> None:
    """Minimalist VirusTotal-inspired modal showing detections, details, sandbox behavior, and Abuse.ch intel."""
    kind = ioc_type or intel_enrichment.classify_indicator(indicator)
    with st.spinner(f"Querying VirusTotal & Abuse.ch for `{indicator}`..."):
        vt = intel_enrichment.lookup_virustotal(indicator, ioc_type=kind, include_behavior=True)
        abuse = intel_enrichment.lookup_abusech(indicator, ioc_type=kind)

    # --- Top VirusTotal-style Verdict Card ---
    with st.container(border=True):
        score_col, meta_col = st.columns([1.15, 2.35], vertical_alignment="center")
        with score_col:
            if vt.get("found"):
                mal = int(vt.get("malicious", 0))
                tot = max(1, int(vt.get("total_engines", 0)))
                st.metric("Security vendors", f"{mal} / {tot}", border=True)
                st.progress(min(1.0, mal / tot))
                with st.container(horizontal=True):
                    st.badge(vt.get("verdict", "Unknown"), color=vt_verdict_color(vt.get("verdict", "")))
                    if vt.get("cached"):
                        st.badge("Cached", color="gray")
            else:
                st.metric("Security vendors", "—", border=True)
                st.badge("Not found / Unavailable", color="gray")

        with meta_col:
            st.code(vt.get("indicator", indicator), language="text")
            if vt.get("found"):
                pe = vt.get("pe_info") or {}
                meta = vt.get("summary_meta") or {}
                with st.container(horizontal=True):
                    st.badge(kind.upper(), color="blue")
                    if vt.get("threat_label") and vt["threat_label"] != "—":
                        st.badge(vt["threat_label"], color="red")
                    if pe.get("OriginalFileName") and pe["OriginalFileName"] != "—":
                        st.badge(f"PE: {pe['OriginalFileName']}", color="gray")
                st.caption(
                    f"Type: **{meta.get('Type', '—')}** · Size: **{meta.get('Size', '—')}** · "
                    f"Signer: **{pe.get('Signer', '—')}** · Last analysis: **{meta.get('Last Analysis', '—')}**"
                )
            elif vt.get("error"):
                st.warning(vt["error"], icon=":material/warning:")

            if vt.get("vt_gui_url"):
                st.link_button("Open on VirusTotal", vt["vt_gui_url"], icon=":material/open_in_new:")

    # --- Abuse.ch Cross-Enrichment Strip ---
    if abuse.get("found"):
        with st.container(border=True):
            with st.container(horizontal=True):
                st.badge(f"Abuse.ch · {abuse.get('source', 'Intel')}", color="orange")
                st.badge(f"Family: {abuse.get('signature', 'Unknown')}", color="red")
                for tag in (abuse.get("tags") or [])[:6]:
                    st.badge(str(tag), color="gray")
            extra_parts = []
            if abuse.get("file_name") and abuse["file_name"] != "—":
                extra_parts.append(f"File: `{abuse['file_name']}`")
            if abuse.get("delivery_method") and abuse["delivery_method"] != "—":
                extra_parts.append(f"Delivery: `{abuse['delivery_method']}`")
            if abuse.get("threat_type") and abuse["threat_type"] != "—":
                extra_parts.append(f"Threat: `{abuse['threat_type']}`")
            if abuse.get("confidence"):
                extra_parts.append(f"Confidence: `{abuse['confidence']}%`")
            if abuse.get("first_seen") and abuse["first_seen"] != "—":
                extra_parts.append(f"First seen: `{abuse['first_seen']}`")
            if extra_parts:
                st.caption(" · ".join(extra_parts))
            if abuse.get("yara_rules"):
                st.caption("YARA hits: " + ", ".join(f"`{r}`" for r in abuse["yara_rules"][:8]))
    elif abuse.get("error"):
        st.caption(f"Abuse.ch: {abuse['error']}")
    else:
        st.caption(f"Abuse.ch ({abuse.get('source', 'Intel')}): no matching record found.")

    # --- VirusTotal-Style 3-Tab Body ---
    if vt.get("found"):
        vt_tab_det, vt_tab_details, vt_tab_beh = st.tabs(["Detection", "Details", "Behavior"])

        with vt_tab_det:
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Malicious", vt.get("malicious", 0), border=True)
            c2.metric("Suspicious", vt.get("suspicious", 0), border=True)
            c3.metric("Harmless", vt.get("harmless", 0), border=True)
            c4.metric("Undetected", vt.get("undetected", 0), border=True)

            vendor_rows = vt.get("vendor_results") or []
            filter_q = st.text_input(
                "Filter security vendors",
                placeholder="Filter by vendor or detection name (e.g. Microsoft, CrowdStrike)...",
                label_visibility="collapsed",
                key=f"vt_vendor_filter_{indicator}",
            )
            if filter_q.strip():
                q_low = filter_q.strip().lower()
                vendor_rows = [
                    r
                    for r in vendor_rows
                    if q_low in r["Vendor"].lower()
                    or q_low in r["Result"].lower()
                    or q_low in r["Category"].lower()
                ]
            st.dataframe(
                vendor_rows,
                width="stretch",
                hide_index=True,
                height=260,
                alt="VirusTotal vendor detection breakdown showing vendor name, verdict category, and detection label",
            )

        with vt_tab_details:
            d_left, d_right = st.columns(2, gap="medium")
            with d_left:
                st.markdown("**Basic properties**")
                meta = vt.get("summary_meta") or {}
                prop_rows = [{"Field": k, "Value": str(v)} for k, v in meta.items() if str(v) != "—"]
                st.table(prop_rows, alt="VirusTotal indicator basic properties and timestamps")
            with d_right:
                st.markdown("**PE & signature metadata**")
                pe = vt.get("pe_info") or {}
                pe_rows = [{"Field": k, "Value": str(v)} for k, v in pe.items() if str(v) != "—"]
                if pe_rows:
                    st.table(pe_rows, alt="Executable signature and PE metadata from VirusTotal")
                else:
                    st.caption("No PE/signature metadata available for this indicator type.")
                if vt.get("names"):
                    st.markdown("**Observed names**")
                    st.caption(", ".join(f"`{n}`" for n in vt["names"]))
                if vt.get("tags"):
                    st.markdown("**Tags**")
                    st.caption(", ".join(f"`{t}`" for t in vt["tags"]))

        with vt_tab_beh:
            beh = vt.get("behavior") or {}
            has_beh = any(beh.get(k) for k in beh)
            if not has_beh:
                st.caption("No sandbox behavior summary available from VirusTotal for this indicator.")
            else:
                if beh.get("mitre_attack_techniques"):
                    st.markdown("**Sandbox MITRE ATT&CK techniques**")
                    for item in beh["mitre_attack_techniques"]:
                        st.markdown(f"- {item}")
                if beh.get("command_executions"):
                    st.markdown("**Command executions**")
                    st.code("\n".join(beh["command_executions"]), language="text")
                if beh.get("processes_created"):
                    st.markdown("**Processes created**")
                    st.code("\n".join(beh["processes_created"]), language="text")
                if beh.get("registry_keys_set"):
                    st.markdown("**Registry keys set**")
                    st.code("\n".join(beh["registry_keys_set"]), language="text")
                if beh.get("files_written"):
                    st.markdown("**Files written**")
                    st.code("\n".join(beh["files_written"]), language="text")
                if beh.get("dns_lookups") or beh.get("ip_traffic"):
                    net_c1, net_c2 = st.columns(2)
                    with net_c1:
                        if beh.get("dns_lookups"):
                            st.markdown("**DNS lookups**")
                            st.code("\n".join(beh["dns_lookups"]), language="text")
                    with net_c2:
                        if beh.get("ip_traffic"):
                            st.markdown("**Contacted IPs**")
                            st.code("\n".join(beh["ip_traffic"]), language="text")

    # --- Attach Enriched Intel to Active Project (or fallback) ---
    if vt.get("found") or abuse.get("found"):
        active_pkg = rehydrate_package(st.session_state.get("last_pkg"))
        with st.container(horizontal=True, horizontal_alignment="right"):
            if active_pkg is not None:
                if st.button(
                    "Save intel to active project",
                    icon=":material/bookmark_added:",
                    type="primary",
                    key=f"append_intel_btn_{indicator}",
                ):
                    vt_score_str = (
                        f"{vt.get('malicious', 0)}/{vt.get('total_engines', 0)}"
                        if vt.get("found")
                        else "Not found"
                    )
                    abuse_str = (
                        f"{abuse.get('source', 'Abuse.ch')}: {abuse.get('signature', 'Listed')}"
                        if abuse.get("found")
                        else "—"
                    )
                    pe = vt.get("pe_info") or {}
                    existing = {r.get("indicator"): r for r in (getattr(active_pkg, "enriched_iocs", []) or [])}
                    existing[indicator] = {
                        "indicator": indicator,
                        "ioc_type": kind,
                        "vt_score": vt_score_str,
                        "vt_verdict": vt.get("verdict", "—") if vt.get("found") else "—",
                        "abusech": abuse_str,
                        "original_filename": pe.get("OriginalFileName", "—"),
                        "vt_gui_url": vt.get("vt_gui_url", ""),
                    }
                    active_pkg.enriched_iocs = list(existing.values())
                    active_pkg.include_intel_in_prompt = True
                    sigma_engine.save_package_to_disk(active_pkg)
                    st.session_state["last_pkg"] = active_pkg
                    st.session_state["tune_notice"] = (
                        f"Saved enrichment for `{indicator}` to **{projects.get_project_display_name(active_pkg)}**."
                    )
                    st.rerun()
            else:
                st.caption("Open a project to save this indicator directly into your project's Intel & IOCs tab.")


@st.dialog("Quick IOC lookup", width="medium")
def show_quick_lookup_dialog() -> None:
    """Quick standalone IOC lookup dialog accessible from the sidebar."""
    st.caption("Enter any SHA-256, SHA-1, MD5 hash, public IPv4, domain, or URL to inspect via VirusTotal & Abuse.ch.")
    quick_ioc = st.text_input(
        "Indicator to inspect",
        placeholder="e.g. 44d88612fea8a8f36de82e1278abb02f or malicious.example.com",
        label_visibility="collapsed",
        key="sidebar_quick_ioc_input",
    )
    if st.button(
        "Inspect on VirusTotal & Abuse.ch",
        icon=":material/travel_explore:",
        type="primary",
        disabled=not quick_ioc.strip(),
        width="stretch",
    ):
        st.session_state["_open_intel_modal"] = quick_ioc.strip()
        st.rerun()
