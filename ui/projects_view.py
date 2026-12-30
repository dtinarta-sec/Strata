"""Project-based workspace: Projects Home grid + 3-tab Project Workspace (Sources -> Intel & IOCs -> Detections)."""

from __future__ import annotations

import re

import streamlit as st

import ingestion
import intel_enrichment
import projects
import sigma_engine
from ui.dialogs import show_create_project_dialog, show_intel_modal
from ui.pack_view import render_detections_section
from ui.shared import cached_build_zip_bundle, render_ioc_hunt_query_panel

PROJECT_TABS = ["1. Sources", "2. Intel & IOCs", "3. Detections"]


def render_projects_home() -> None:
    """Render the clean Projects Home landing page with cards, search, and '+ New project'."""
    if st.session_state.get("tune_notice"):
        st.success(st.session_state["tune_notice"], icon=":material/check_circle:")
        st.session_state["tune_notice"] = None

    saved_projects = sigma_engine.list_saved_packages()

    # --- Top Bar: Search + New Project + Combined ATT&CK ---
    with st.container(border=True):
        h_left, h_right = st.columns([2.4, 2.2], vertical_alignment="center")
        with h_left:
            st.subheader("Projects", anchor=False)
            st.caption(
                f"{len(saved_projects)} investigation workspace(s) · "
                "Add multiple CTI reports, enrich IOCs, and build kill-chain detections per project."
            )
        with h_right:
            with st.container(horizontal=True, horizontal_alignment="right"):
                if saved_projects:
                    combined_json = sigma_engine.build_combined_navigator_layer([p for _, p in saved_projects])
                    st.download_button(
                        label="Combined ATT&CK (.json)",
                        data=combined_json,
                        file_name="strata_combined_navigator_layer.json",
                        mime="application/json",
                        icon=":material/map:",
                        key="home_combined_attack_btn",
                    )
                if st.button(
                    "New project",
                    icon=":material/add:",
                    type="primary",
                    key="home_new_project_btn",
                ):
                    show_create_project_dialog()

    if not saved_projects:
        with st.container(border=True):
            st.markdown("#### Start your first detection project")
            st.caption(
                "A project groups multiple threat reports (URLs, PDFs, notes), shared IOC enrichment, "
                "and validated Sigma detections into one organized workspace."
            )
            if st.button(
                "Create your first project",
                icon=":material/create_new_folder:",
                type="primary",
                key="empty_home_new_project_btn",
            ):
                show_create_project_dialog()
        return

    search_q = st.text_input(
        "Filter projects",
        placeholder="Search projects by name, summary, or slug...",
        label_visibility="collapsed",
        key="projects_home_search",
    ).strip().lower()

    visible = [
        (folder, pkg)
        for folder, pkg in saved_projects
        if not search_q
        or search_q in projects.get_project_display_name(pkg).lower()
        or search_q in pkg.campaign_slug.lower()
        or search_q in (pkg.campaign_summary or "").lower()
        or search_q in (getattr(pkg, "project_description", "") or "").lower()
    ]

    if not visible:
        st.info("No projects match your search filter.", icon=":material/search:")
        return

    # --- Clean 2-Column Project Card Grid ---
    for row_start in range(0, len(visible), 2):
        cols = st.columns(2, gap="medium")
        for col_idx, (folder, pkg) in enumerate(visible[row_start : row_start + 2]):
            display_name = projects.get_project_display_name(pkg)
            src_cnt = len(getattr(pkg, "sources", []) or [])
            rule_cnt = len(pkg.rules)
            ioc_cnt = len(getattr(pkg, "enriched_iocs", []) or [])
            cve_cnt = len(getattr(pkg, "enriched_cves", []) or [])
            fix_cnt = projects.count_project_fixtures(pkg)
            updated_label = getattr(pkg, "updated_at", "") or pkg.created_at
            blurb = (getattr(pkg, "project_description", "") or pkg.campaign_summary or "").strip()
            if len(blurb) > 155:
                blurb = blurb[:152].rstrip() + "..."

            with cols[col_idx]:
                with st.container(border=True, height="stretch"):
                    st.markdown(f"#### {display_name}")
                    st.caption(f"Updated {updated_label} · `{pkg.campaign_slug}`")
                    if blurb:
                        st.write(blurb)
                    else:
                        st.caption("No summary yet — open project to add CTI sources.")

                    with st.container(horizontal=True):
                        st.badge(f"{src_cnt} source(s)", color="gray")
                        st.badge(f"{rule_cnt} rule(s)", color="blue" if rule_cnt else "gray")
                        if ioc_cnt or cve_cnt:
                            st.badge(f"{ioc_cnt} IOC · {cve_cnt} CVE", color="orange")
                        if fix_cnt:
                            st.badge(f"{fix_cnt} fixture(s)", color="green")

                    st.space("small")
                    act_l, act_r = st.columns([2.2, 1.0], vertical_alignment="center")
                    with act_l:
                        if st.button(
                            "Open project",
                            icon=":material/arrow_forward:",
                            type="primary",
                            width="stretch",
                            key=f"open_proj_btn_{pkg.campaign_slug}",
                        ):
                            st.session_state["last_pkg"] = pkg
                            st.session_state["_pending_project_tab"] = (
                                "3. Detections" if pkg.rules else "1. Sources"
                            )
                            st.rerun()
                    with act_r:
                        with st.popover("Delete", icon=":material/delete:", width="stretch"):
                            st.caption(f"Permanently delete `{pkg.campaign_slug}` and its saved rules/fixtures?")
                            if st.button(
                                "Confirm delete",
                                type="primary",
                                width="stretch",
                                key=f"confirm_del_proj_{pkg.campaign_slug}",
                            ):
                                sigma_engine.delete_saved_package(folder)
                                if (
                                    st.session_state.get("last_pkg") is not None
                                    and st.session_state["last_pkg"].campaign_slug == pkg.campaign_slug
                                ):
                                    st.session_state["last_pkg"] = None
                                st.session_state["tune_notice"] = f"Deleted project **{display_name}**."
                                st.rerun()


def _render_project_sources_tab(pkg: sigma_engine.DetectionPackage, active_model: str) -> None:
    """Tab 1: Multi-source CTI ingestion (URL + screenshot scan, PDF + vision, Screenshots upload, Paste) + Generate."""
    # --- Card 1: Add CTI Source ---
    with st.container(border=True):
        st.markdown("**Add CTI report, screenshots, or threat note to this project**")
        tab_url, tab_upload, tab_shots, tab_paste = st.tabs(["URL", "Upload file", "Screenshots", "Paste or sample"])

        with tab_url:
            url_col, btn_col = st.columns([4, 1.2], vertical_alignment="bottom")
            with url_col:
                url_input = st.text_input(
                    "Threat report URL",
                    placeholder="https://thedfirreport.com/...",
                    label_visibility="collapsed",
                    key=f"proj_url_in_{pkg.campaign_slug}",
                )
            with btn_col:
                fetch_clicked = st.button(
                    "Fetch & add",
                    icon=":material/download:",
                    width="stretch",
                    disabled=not url_input.strip(),
                    key=f"proj_url_btn_{pkg.campaign_slug}",
                )
            scan_imgs_opt = st.checkbox(
                "Also scan webpage for technical screenshots (choose thumbnails to transcribe with AI vision)",
                value=True,
                key=f"proj_url_scan_imgs_{pkg.campaign_slug}",
            )

            url_imgs_key = f"_proj_url_imgs_{pkg.campaign_slug}"
            if fetch_clicked:
                with st.spinner("Downloading article text and scanning for screenshots..."):
                    text, status_msg = ingestion.extract_from_url(url_input)
                    if text:
                        cleaned_url = url_input.strip()
                        title_hint = cleaned_url.replace("https://", "").replace("http://", "").rstrip("/")
                        projects.add_project_source(
                            pkg,
                            title=title_hint[:90],
                            source_type="url",
                            content=text,
                            origin=cleaned_url,
                        )
                        st.session_state["last_pkg"] = pkg
                        notice = f"Added URL source ({len(text):,} characters)."
                        if scan_imgs_opt:
                            found_imgs, _ = ingestion.extract_images_from_url(cleaned_url, max_images=12)
                            if found_imgs:
                                st.session_state[url_imgs_key] = {
                                    "origin_url": cleaned_url,
                                    "title_hint": title_hint[:60],
                                    "images": found_imgs,
                                }
                                notice += (
                                    f" Found **{len(found_imgs)}** candidate screenshot(s) below — "
                                    "check the technical ones to transcribe with AI vision."
                                )
                            else:
                                st.session_state.pop(url_imgs_key, None)
                        st.session_state["tune_notice"] = notice
                        st.rerun()
                    else:
                        st.error(status_msg, icon=":material/error:")

            # Selectable Thumbnail Picker for Discovered Webpage Screenshots
            url_img_state = st.session_state.get(url_imgs_key)
            if url_img_state and url_img_state.get("images"):
                imgs = url_img_state["images"]
                with st.container(border=True):
                    sh_l, sh_r = st.columns([3.2, 1.0], vertical_alignment="center")
                    with sh_l:
                        st.markdown(f"**Screenshots found on webpage ({len(imgs)})**")
                        st.caption(
                            "Check only technical screenshots (command lines, process trees, logs, scripts) to transcribe."
                        )
                    with sh_r:
                        if st.button("Dismiss", key=f"proj_dismiss_url_imgs_{pkg.campaign_slug}", width="stretch"):
                            st.session_state.pop(url_imgs_key, None)
                            st.rerun()

                    selected_imgs: list[dict[str, str]] = []
                    for r_start in range(0, len(imgs), 3):
                        thumb_cols = st.columns(3, gap="small")
                        for c_idx, img_meta in enumerate(imgs[r_start : r_start + 3]):
                            global_i = r_start + c_idx
                            with thumb_cols[c_idx]:
                                st.image(img_meta["url"], width="stretch")
                                short_lbl = img_meta["alt"] or img_meta["filename"]
                                if len(short_lbl) > 48:
                                    short_lbl = short_lbl[:45] + "..."
                                picked = st.checkbox(
                                    short_lbl,
                                    value=False,
                                    key=f"proj_url_img_chk_{pkg.campaign_slug}_{global_i}",
                                )
                                if picked:
                                    selected_imgs.append(img_meta)

                    if st.button(
                        f"Transcribe selected screenshots ({len(selected_imgs)}) with {active_model}",
                        icon=":material/visibility:",
                        type="primary",
                        disabled=len(selected_imgs) == 0,
                        key=f"proj_transcribe_url_imgs_{pkg.campaign_slug}",
                    ):
                        with st.spinner(f"Downloading and reading {len(selected_imgs)} screenshot(s) via {active_model}..."):
                            payload: list[tuple[str, bytes, str]] = []
                            skipped = 0
                            for item in selected_imgs[:8]:
                                raw_img, mime, _ = ingestion.download_image_bytes(item["url"])
                                if raw_img and mime:
                                    payload.append((item["alt"] or item["filename"], raw_img, mime))
                                else:
                                    skipped += 1
                            if not payload:
                                st.error(
                                    "Could not download the selected image(s) (site may block hotlinking). "
                                    "Save them locally and drop them in the **Screenshots** tab instead.",
                                    icon=":material/error:",
                                )
                            else:
                                transcribed, t_msg = sigma_engine.transcribe_cti_images(
                                    payload,
                                    model_name=active_model,
                                    context_hint=f"Article URL: {url_img_state['origin_url']}",
                                )
                                if transcribed:
                                    projects.add_project_source(
                                        pkg,
                                        title=f"Screenshots ({len(payload)}): {url_img_state['title_hint']}",
                                        source_type="image",
                                        content=transcribed,
                                        origin=url_img_state["origin_url"],
                                    )
                                    st.session_state["last_pkg"] = pkg
                                    st.session_state.pop(url_imgs_key, None)
                                    extra_note = f" ({skipped} skipped)" if skipped else ""
                                    st.session_state["tune_notice"] = (
                                        f"Transcribed {len(payload)} webpage screenshot(s){extra_note} into project sources."
                                    )
                                    st.rerun()
                                else:
                                    st.error(t_msg, icon=":material/error:")

        with tab_upload:
            uploaded_file = st.file_uploader(
                "Upload a PDF, TXT, or Markdown threat report",
                type=["pdf", "txt", "md"],
                label_visibility="collapsed",
                key=f"proj_file_up_{pkg.campaign_slug}",
            )
            if uploaded_file is not None:
                raw_bytes = uploaded_file.getvalue()
                if uploaded_file.name.lower().endswith(".pdf"):
                    total_pages = ingestion.get_pdf_page_count(raw_bytes)
                    start_p, end_p = 1, total_pages
                    if total_pages > 1:
                        p1, p2 = st.columns(2)
                        with p1:
                            start_p = int(
                                st.number_input(
                                    "Start page",
                                    min_value=1,
                                    max_value=total_pages,
                                    value=1,
                                    step=1,
                                    key=f"proj_pdf_start_{pkg.campaign_slug}_{uploaded_file.name}",
                                )
                            )
                        with p2:
                            end_p = int(
                                st.number_input(
                                    "End page",
                                    min_value=1,
                                    max_value=total_pages,
                                    value=total_pages,
                                    step=1,
                                    key=f"proj_pdf_end_{pkg.campaign_slug}_{uploaded_file.name}",
                                )
                            )

                    b_txt, b_vis = st.columns(2)
                    with b_txt:
                        if st.button(
                            f"Add PDF text ({total_pages} pp.)",
                            icon=":material/add:",
                            type="primary",
                            width="stretch",
                            key=f"proj_add_pdf_btn_{pkg.campaign_slug}",
                        ):
                            if start_p > end_p:
                                st.error("Start page must be less than or equal to end page.")
                            else:
                                sliced, _ = ingestion.extract_from_pdf(
                                    raw_bytes, start_page=start_p, end_page=end_p
                                )
                                label = (
                                    f"{uploaded_file.name} (pp. {start_p}–{end_p})"
                                    if (start_p > 1 or end_p < total_pages)
                                    else uploaded_file.name
                                )
                                projects.add_project_source(
                                    pkg,
                                    title=label,
                                    source_type="pdf",
                                    content=sliced,
                                    origin=uploaded_file.name,
                                )
                                st.session_state["last_pkg"] = pkg
                                st.session_state["tune_notice"] = f"Added `{label}` ({len(sliced):,} characters)."
                                st.rerun()

                    with b_vis:
                        if st.button(
                            "Read PDF screenshots (AI vision)",
                            icon=":material/visibility:",
                            width="stretch",
                            key=f"proj_add_pdf_vision_btn_{pkg.campaign_slug}",
                            help="Renders up to 6 selected PDF pages as images so Gemini can read embedded terminal/log screenshots.",
                        ):
                            if start_p > end_p:
                                st.error("Start page must be less than or equal to end page.")
                            else:
                                with st.spinner(f"Rendering PDF pages and reading screenshots via {active_model}..."):
                                    rendered = ingestion.render_pdf_pages_as_images(
                                        raw_bytes, start_page=start_p, end_page=end_p, max_pages=6
                                    )
                                    payload = [
                                        (f"{uploaded_file.name} — Page {p_no}", png_b, mime)
                                        for p_no, png_b, mime in rendered
                                    ]
                                    transcribed, t_msg = sigma_engine.transcribe_cti_images(
                                        payload,
                                        model_name=active_model,
                                        context_hint=f"PDF Advisory: {uploaded_file.name} (pp. {start_p}-{end_p})",
                                    )
                                    if transcribed:
                                        label = f"PDF Visuals: {uploaded_file.name} (pp. {start_p}–{min(end_p, start_p + 5)})"
                                        projects.add_project_source(
                                            pkg,
                                            title=label,
                                            source_type="image",
                                            content=transcribed,
                                            origin=uploaded_file.name,
                                        )
                                        st.session_state["last_pkg"] = pkg
                                        st.session_state["tune_notice"] = (
                                            f"Transcribed visual content from {len(payload)} PDF page(s)."
                                        )
                                        st.rerun()
                                    else:
                                        st.error(t_msg, icon=":material/error:")
                else:
                    if st.button(
                        f"Add `{uploaded_file.name}`",
                        icon=":material/add:",
                        type="primary",
                        key=f"proj_add_txt_btn_{pkg.campaign_slug}",
                    ):
                        extracted = ingestion.extract_from_text_bytes(raw_bytes)
                        projects.add_project_source(
                            pkg,
                            title=uploaded_file.name,
                            source_type="file",
                            content=extracted,
                            origin=uploaded_file.name,
                        )
                        st.session_state["last_pkg"] = pkg
                        st.session_state["tune_notice"] = (
                            f"Added `{uploaded_file.name}` ({len(extracted):,} characters)."
                        )
                        st.rerun()

        with tab_shots:
            st.caption(
                "Upload screenshots of command lines, Process Hacker / Sysmon trees, PowerShell scripts, or Cloudflare-blocked "
                "report figures. Gemini transcribes verbatim telemetry into an editable project source (and auto-extracts IOCs)."
            )
            shot_files = st.file_uploader(
                "Upload technical screenshots (.png, .jpg, .webp)",
                type=["png", "jpg", "jpeg", "webp"],
                accept_multiple_files=True,
                label_visibility="collapsed",
                key=f"proj_shots_up_{pkg.campaign_slug}",
            )
            if shot_files:
                shot_label = st.text_input(
                    "Source label (optional)",
                    value=f"Screenshots ({len(shot_files)} image(s))",
                    key=f"proj_shots_label_{pkg.campaign_slug}",
                )
                prev_cols = st.columns(min(4, len(shot_files)), gap="small")
                for idx_f, sf in enumerate(shot_files[:8]):
                    with prev_cols[idx_f % len(prev_cols)]:
                        st.image(sf.getvalue(), caption=sf.name[:32], width="stretch")
                if len(shot_files) > 8:
                    st.caption(f"Up to 8 screenshots are transcribed per batch (showing first 8 of {len(shot_files)}).")

                if st.button(
                    f"Transcribe & add {min(8, len(shot_files))} screenshot(s) ({active_model})",
                    icon=":material/visibility:",
                    type="primary",
                    key=f"proj_transcribe_shots_btn_{pkg.campaign_slug}",
                ):
                    with st.spinner(f"Reading screenshots with Vertex AI ({active_model})..."):
                        payload: list[tuple[str, bytes, str]] = []
                        for sf in shot_files[:8]:
                            raw_b = sf.getvalue()
                            mime = ingestion.detect_image_mime(raw_b, fallback_name=sf.name) or "image/png"
                            payload.append((sf.name, raw_b, mime))
                        transcribed, t_msg = sigma_engine.transcribe_cti_images(
                            payload,
                            model_name=active_model,
                            context_hint=shot_label.strip(),
                        )
                        if transcribed:
                            projects.add_project_source(
                                pkg,
                                title=shot_label.strip() or f"Screenshots ({len(payload)})",
                                source_type="image",
                                content=transcribed,
                                origin=", ".join(sf.name for sf in shot_files[:4]),
                            )
                            st.session_state["last_pkg"] = pkg
                            st.session_state["tune_notice"] = (
                                f"Transcribed {len(payload)} screenshot(s) ({len(transcribed):,} characters) into project sources."
                            )
                            st.rerun()
                        else:
                            st.error(t_msg, icon=":material/error:")

        with tab_paste:
            paste_title = st.text_input(
                "Source label (optional)",
                placeholder="e.g. Internal sandbox notes, Vendor blog excerpt",
                key=f"proj_paste_title_{pkg.campaign_slug}",
            )
            paste_body = st.text_area(
                "Paste threat report or analyst notes",
                height=150,
                placeholder="Paste raw threat intelligence text, command lines, or behavior notes...",
                label_visibility="collapsed",
                key=f"proj_paste_body_{pkg.campaign_slug}",
            )
            pc1, pc2 = st.columns([1.4, 1.4])
            with pc1:
                if st.button(
                    "Add pasted notes",
                    icon=":material/add:",
                    type="primary",
                    width="stretch",
                    disabled=not paste_body.strip(),
                    key=f"proj_add_paste_btn_{pkg.campaign_slug}",
                ):
                    label = paste_title.strip() or f"Pasted notes #{len(pkg.sources) + 1}"
                    projects.add_project_source(
                        pkg,
                        title=label,
                        source_type="paste",
                        content=paste_body,
                        origin="Manual paste",
                    )
                    st.session_state["last_pkg"] = pkg
                    st.session_state["tune_notice"] = f"Added **{label}** ({len(paste_body):,} characters)."
                    st.rerun()
            with pc2:
                if st.button(
                    "Load sample intrusion report",
                    icon=":material/description:",
                    width="stretch",
                    key=f"proj_add_sample_btn_{pkg.campaign_slug}",
                ):
                    projects.add_project_source(
                        pkg,
                        title="Sample 4-Stage Intrusion Demo",
                        source_type="sample",
                        content=ingestion.SAMPLE_REPORT,
                        origin="Built-in sample",
                    )
                    st.session_state["last_pkg"] = pkg
                    st.session_state["tune_notice"] = "Added sample intrusion report to project sources."
                    st.rerun()

    # --- Card 2: Project Sources List & Generate / Smart Append Bar ---
    sources = list(getattr(pkg, "sources", []) or [])
    with st.container(border=True):
        st.markdown(f"**Project sources ({len(sources)})**")
        if not sources:
            st.caption(
                "No CTI sources added yet. Fetch a URL, upload a PDF/TXT report, paste notes, "
                "or load the sample report above — you can add multiple reports to the same project."
            )
            return

        for s_idx, src in enumerate(sources):
            tokens_est = len(src.content) // 4
            row_l, row_r = st.columns([0.45, 5.55], vertical_alignment="center")
            with row_l:
                chk = st.checkbox(
                    f"Include {src.title}",
                    value=src.included,
                    label_visibility="collapsed",
                    key=f"src_inc_{pkg.campaign_slug}_{src.source_id}",
                )
                if chk != src.included:
                    projects.update_project_source(pkg, src.source_id, included=chk)
                    st.session_state["last_pkg"] = pkg
                    st.rerun()

            with row_r:
                exp_title = (
                    f"[{src.source_type.upper()}] {src.title} · "
                    f"{len(src.content):,} chars (~{tokens_est:,} tokens)"
                )
                with st.expander(exp_title, expanded=False):
                    edit_key = f"src_edit_{pkg.campaign_slug}_{src.source_id}"
                    st.session_state.setdefault(edit_key, src.content)
                    trimmed = st.text_area(
                        "Preview or trim boilerplate from this source",
                        height=180,
                        key=edit_key,
                        label_visibility="collapsed",
                    )
                    sc1, sc2 = st.columns([1.4, 1.0])
                    with sc1:
                        if st.button(
                            "Save trimmed text",
                            icon=":material/save:",
                            key=f"src_save_{pkg.campaign_slug}_{src.source_id}",
                        ):
                            projects.update_project_source(pkg, src.source_id, content=trimmed)
                            st.session_state["last_pkg"] = pkg
                            st.session_state["tune_notice"] = f"Saved edits to `{src.title}`."
                            st.rerun()
                    with sc2:
                        if st.button(
                            "Remove source",
                            icon=":material/delete:",
                            key=f"src_del_{pkg.campaign_slug}_{src.source_id}",
                        ):
                            projects.remove_project_source(pkg, src.source_id)
                            st.session_state["last_pkg"] = pkg
                            st.session_state["tune_notice"] = f"Removed `{src.title}`."
                            st.rerun()

        st.divider()
        combined_prompt, included_cnt = projects.compose_project_cti_prompt(pkg)
        total_chars = len(combined_prompt)
        total_tokens = total_chars // 4

        # Generation Options Row
        if pkg.rules:
            g1, g2, g3 = st.columns([1.3, 1.1, 1.3])
        else:
            g1, g2 = st.columns(2)
            g3 = None

        with g1:
            rule_depth = st.selectbox(
                "Rule focus",
                options=list(sigma_engine.RULE_DEPTH_PRESETS.keys()),
                index=0,
                key="gen_rule_depth",
                help="Controls how many kill-chain Sigma rules Gemini drafts from the selected sources.",
            )
        with g2:
            target_env = st.selectbox(
                "Target environment",
                options=sigma_engine.TARGET_ENV_OPTIONS,
                index=0,
                key="gen_target_env",
                help="Optional OS or logsource focus hint.",
            )

        gen_mode = "replace"
        if g3 is not None:
            with g3:
                mode_choice = st.selectbox(
                    "Existing rules handling",
                    options=["Append new rules (Smart)", "Replace all rules"],
                    index=0,
                    key=f"gen_mode_{pkg.campaign_slug}",
                    help=(
                        "Smart Append sends your existing rules as context so Gemini only drafts "
                        "net-new detections from newly added reports without duplicating coverage."
                    ),
                )
                gen_mode = "append" if mode_choice.startswith("Append") else "replace"

        intel_active = bool(
            getattr(pkg, "include_intel_in_prompt", True)
            and (getattr(pkg, "enriched_cves", []) or getattr(pkg, "enriched_iocs", []))
        )
        info_col, action_col = st.columns([2.4, 1.6], vertical_alignment="center")
        with info_col:
            intel_note = " · +Enriched intel" if intel_active else ""
            st.caption(
                f"Selected: **{included_cnt}/{len(sources)} source(s)** · "
                f"{total_chars:,} chars (~{total_tokens:,} tokens){intel_note} · Model: `{active_model}`"
            )
        with action_col:
            btn_label = (
                "Smart-append new rules" if (pkg.rules and gen_mode == "append") else "Generate detection pack"
            )
            generate_clicked = st.button(
                btn_label,
                icon=":material/auto_awesome:",
                type="primary",
                width="stretch",
                disabled=included_cnt == 0 or not combined_prompt.strip(),
                key="proj_generate_btn",
            )

        if generate_clicked:
            existing_ctx = pkg.rules if (pkg.rules and gen_mode == "append") else None
            with st.status("Generating and validating Sigma rules...", expanded=True) as status:
                gen_pkg, gen_err = sigma_engine.generate_kill_chain_package(
                    combined_prompt,
                    f"Project: {projects.get_project_display_name(pkg)} ({included_cnt} source(s))",
                    on_status=status.write,
                    rule_depth=rule_depth,
                    target_env=target_env,
                    model_name=active_model,
                    existing_rules=existing_ctx,
                )
                if gen_pkg:
                    updated_proj, added_n = projects.merge_generated_rules_into_project(
                        pkg,
                        gen_pkg,
                        mode=gen_mode if existing_ctx else "replace",
                    )
                    st.session_state["last_pkg"] = updated_proj
                    st.session_state["_pending_project_tab"] = "3. Detections"
                    verb = "Appended" if existing_ctx else "Generated"
                    st.session_state["tune_notice"] = (
                        f"{verb} **{added_n}** validated Sigma rule(s) "
                        f"(project total: **{len(updated_proj.rules)}**)."
                    )
                    status.update(label=f"{verb} {added_n} validated Sigma rule(s).", state="complete", expanded=False)
                    st.rerun()
                else:
                    status.update(label="Generation failed.", state="error")
                    st.error(gen_err, icon=":material/error:")


def _render_project_intel_tab(pkg: sigma_engine.DetectionPackage, target_siem: str) -> None:
    """Tab 2: Unified Project Intel & IOCs hub pooling all sources + KEV/VT/Abuse.ch + zero-cost IOC hunt queries."""
    pooled = projects.pool_project_iocs(pkg)
    buckets = pooled["buckets"]
    provenance = pooled["provenance"]
    inspectable = pooled["inspectable"]

    # --- Top Bar: AI Prompt Inclusion Toggle & One-Click Batch Enrich ---
    with st.container(border=True):
        top_l, top_r = st.columns([2.4, 1.8], vertical_alignment="center")
        with top_l:
            st.markdown("**Project Threat Intel & IOC Hub**")
            st.caption(
                f"Automatically pooled across {len(getattr(pkg, 'sources', []) or [])} project source(s): "
                f"**{pooled['total_cves']} CVE(s)** · **{pooled['total_iocs']} IOC(s)**"
            )
        with top_r:
            inc_intel = st.toggle(
                "Include enriched intel when generating rules",
                value=bool(getattr(pkg, "include_intel_in_prompt", True)),
                key=f"proj_inc_intel_{pkg.campaign_slug}",
                help="Feeds saved CISA KEV and VirusTotal/Abuse.ch findings to Gemini automatically without editing source text.",
            )
            if inc_intel != getattr(pkg, "include_intel_in_prompt", True):
                pkg.include_intel_in_prompt = inc_intel
                sigma_engine.save_package_to_disk(pkg)
                st.session_state["last_pkg"] = pkg

        b_c1, b_c2 = st.columns([1.1, 2.8], vertical_alignment="bottom")
        with b_c1:
            vt_cap = st.number_input(
                "VT live cap / click",
                min_value=1,
                max_value=4,
                value=3,
                step=1,
                key=f"proj_vt_cap_{pkg.campaign_slug}",
                help="Limits live VirusTotal calls per click (free tier is 4/min). Cached lookups are always free.",
            )
        with b_c2:
            if st.button(
                "Batch enrich all project IOCs & CVEs (KEV · Abuse.ch · VT)",
                icon=":material/bolt:",
                type="primary",
                width="stretch",
                disabled=not (pooled["total_cves"] or pooled["total_iocs"]),
                key=f"proj_batch_enrich_btn_{pkg.campaign_slug}",
            ):
                all_text = "\n".join(
                    buckets["cves"]
                    + buckets["sha256"]
                    + buckets["sha1"]
                    + buckets["md5"]
                    + buckets["ipv4"]
                    + buckets["domains"]
                    + buckets["urls"]
                )
                with st.spinner("Enriching pooled project CVEs (CISA KEV) and IOCs (Abuse.ch + VirusTotal)..."):
                    batch_res = intel_enrichment.batch_enrich_report(
                        all_text, max_vt_live=int(vt_cap), max_abusech=12
                    )
                    existing_cves = {c.get("cve_id"): c for c in (getattr(pkg, "enriched_cves", []) or [])}
                    for c in batch_res["cves"]:
                        existing_cves[c["cve_id"]] = c
                    pkg.enriched_cves = list(existing_cves.values())

                    existing_iocs = {r.get("indicator"): r for r in (getattr(pkg, "enriched_iocs", []) or [])}
                    for row in batch_res["iocs"]:
                        existing_iocs[row["indicator"]] = {
                            "indicator": row["indicator"],
                            "ioc_type": row["ioc_type"],
                            "vt_score": row["vt_score"],
                            "vt_verdict": row["vt_verdict"],
                            "abusech": row["abusech"],
                            "original_filename": row["original_filename"],
                            "vt_gui_url": row.get("vt_gui_url", ""),
                        }
                    pkg.enriched_iocs = list(existing_iocs.values())
                    sigma_engine.save_package_to_disk(pkg)
                    st.session_state["last_pkg"] = pkg
                    st.session_state["tune_notice"] = (
                        f"Enriched and saved {len(pkg.enriched_cves)} CVE(s) and {len(pkg.enriched_iocs)} IOC(s) "
                        f"(VT live: {batch_res['vt_live_used']}, cached: {batch_res['vt_cached_used']})."
                    )
                    st.rerun()

    # --- Saved CISA KEV CVEs ---
    pkg_cves = list(getattr(pkg, "enriched_cves", []) or [])
    if pkg_cves:
        st.markdown("**CISA KEV CVEs**")
        kev_rows = [
            {
                "CVE": item.get("cve_id", "—"),
                "CISA KEV": "Exploited (KEV)" if item.get("in_kev") else "Not in KEV",
                "Vendor / Product": (
                    f"{item.get('vendor', '—')} · {item.get('product', '—')}" if item.get("in_kev") else "—"
                ),
                "Vulnerability": item.get("name", "—"),
                "Ransomware": item.get("ransomware_use", "—"),
                "Source": ", ".join(provenance.get(str(item.get("cve_id", "")), ["Saved intel"])),
            }
            for item in pkg_cves
        ]
        st.dataframe(
            kev_rows,
            width="stretch",
            hide_index=True,
            alt="CISA KEV vulnerability enrichment results across project sources",
        )
    elif buckets["cves"]:
        st.caption(f"Detected CVEs pending KEV check: {', '.join(f'`{c}`' for c in buckets['cves'][:12])}")

    # --- Enriched & Pooled IOCs + VirusTotal Modal Launcher ---
    pkg_iocs = list(getattr(pkg, "enriched_iocs", []) or [])
    enriched_map = {str(r.get("indicator")): r for r in pkg_iocs}
    if inspectable:
        st.markdown("**Pooled project indicators**")
        ioc_rows = []
        for val, kind, src_label in inspectable:
            enr = enriched_map.get(val, {})
            ioc_rows.append(
                {
                    "Type": kind.upper(),
                    "Indicator": val,
                    "Source": src_label,
                    "VirusTotal": enr.get("vt_score", "—"),
                    "Verdict": enr.get("vt_verdict", "—"),
                    "Abuse.ch": enr.get("abusech", "—"),
                    "PE OriginalFileName": enr.get("original_filename", "—"),
                }
            )
        st.dataframe(
            ioc_rows,
            width="stretch",
            hide_index=True,
            alt="Deduplicated indicators pooled across all CTI sources in this project with enrichment status",
        )

        ic1, ic2 = st.columns([3, 1.3], vertical_alignment="bottom")
        with ic1:
            pick_idx = st.selectbox(
                "Inspect any indicator in VirusTotal & Abuse.ch view",
                options=range(len(inspectable)),
                format_func=lambda i: f"[{inspectable[i][1].upper()}] {inspectable[i][0]}",
                key=f"proj_ioc_pick_{pkg.campaign_slug}",
            )
        with ic2:
            if st.button(
                "Open VT view",
                icon=":material/travel_explore:",
                type="primary",
                width="stretch",
                key="open_vt_modal_btn",
            ):
                show_intel_modal(inspectable[pick_idx][0], inspectable[pick_idx][1])

        # Zero-AI-cost IOC Hunting Queries across all pooled project IOCs
        hunt_fmt = target_siem if target_siem in intel_enrichment.IOC_HUNT_FORMATS else "lucene"
        render_ioc_hunt_query_panel(
            buckets,
            key_prefix=f"proj_{pkg.campaign_slug}",
            default_format=hunt_fmt,
        )
    else:
        st.info(
            "No hashes, IPs, domains, or URLs detected in your project sources yet. "
            "Add CTI sources in **1. Sources** or paste extra indicators below.",
            icon=":material/info:",
        )

    with st.expander("Add & enrich extra manual CVEs or IOCs", expanded=False):
        add_intel_text = st.text_area(
            "Paste extra CVEs, hashes, IPs, domains, or URLs",
            height=85,
            label_visibility="collapsed",
            placeholder="Paste extra CVEs, SHA-256 hashes, public IPs, or domains...",
            key=f"pack_add_intel_{pkg.campaign_slug}",
        )
        if st.button(
            "Enrich & save to project",
            icon=":material/bolt:",
            disabled=not add_intel_text.strip(),
            key=f"pack_enrich_save_btn_{pkg.campaign_slug}",
        ):
            with st.spinner("Running CISA KEV, Abuse.ch, and VirusTotal enrichment..."):
                new_batch = intel_enrichment.batch_enrich_report(add_intel_text, max_vt_live=3, max_abusech=10)
                existing_cves = {c.get("cve_id"): c for c in pkg_cves}
                for c in new_batch["cves"]:
                    existing_cves[c["cve_id"]] = c
                pkg.enriched_cves = list(existing_cves.values())

                existing_iocs = {r.get("indicator"): r for r in pkg_iocs}
                for row in new_batch["iocs"]:
                    existing_iocs[row["indicator"]] = {
                        "indicator": row["indicator"],
                        "ioc_type": row["ioc_type"],
                        "vt_score": row["vt_score"],
                        "vt_verdict": row["vt_verdict"],
                        "abusech": row["abusech"],
                        "original_filename": row["original_filename"],
                        "vt_gui_url": row.get("vt_gui_url", ""),
                    }
                pkg.enriched_iocs = list(existing_iocs.values())
                sigma_engine.save_package_to_disk(pkg)
                st.session_state["last_pkg"] = pkg
                st.session_state["tune_notice"] = (
                    f"Saved {len(pkg.enriched_cves)} CVE(s) and {len(pkg.enriched_iocs)} IOC(s)."
                )
                st.rerun()


def render_project_workspace(
    pkg: sigma_engine.DetectionPackage,
    target_siem: str,
    pipeline: str,
    active_model: str,
) -> None:
    """Render an open Project with top breadcrumb, live status strip, and 3-tab workflow."""
    if st.session_state.get("tune_notice"):
        st.success(st.session_state["tune_notice"], icon=":material/check_circle:")
        st.session_state["tune_notice"] = None
    if st.session_state.get("tune_warning"):
        st.warning(st.session_state["tune_warning"], icon=":material/warning:")
        st.session_state["tune_warning"] = None

    display_name = projects.get_project_display_name(pkg)
    src_cnt = len(getattr(pkg, "sources", []) or [])
    pooled = projects.pool_project_iocs(pkg)
    fix_cnt = projects.count_project_fixtures(pkg)

    # --- Clean Project Header Bar ---
    with st.container(border=True):
        top_l, top_r = st.columns([2.5, 2.0], vertical_alignment="top")
        with top_l:
            with st.container(horizontal=True, vertical_alignment="center"):
                if st.button("All projects", icon=":material/arrow_back:", key="proj_back_home_btn"):
                    st.session_state["last_pkg"] = None
                    st.rerun()
                st.subheader(display_name, anchor=False)
            model_note = f" · `{pkg.model_used}`" if getattr(pkg, "model_used", "") else ""
            st.caption(
                f"{src_cnt} source(s) · {pooled['total_iocs']} IOC(s) · {pooled['total_cves']} CVE(s) · "
                f"{len(pkg.rules)} rule(s) · {fix_cnt} fixture(s){model_note}"
            )
            summary_txt = (pkg.campaign_summary or getattr(pkg, "project_description", "") or "").strip()
            if summary_txt:
                st.write(summary_txt)

        with top_r:
            with st.container(horizontal=True, horizontal_alignment="right"):
                with st.popover("Rename", icon=":material/edit:"):
                    new_name = st.text_input("Project name", value=display_name, key=f"ren_name_{pkg.campaign_slug}")
                    new_desc = st.text_area(
                        "Description",
                        value=getattr(pkg, "project_description", "") or "",
                        height=70,
                        key=f"ren_desc_{pkg.campaign_slug}",
                    )
                    if st.button("Save details", type="primary", width="stretch", key=f"ren_save_{pkg.campaign_slug}"):
                        pkg.project_name = new_name.strip() or display_name
                        pkg.project_description = new_desc.strip()
                        sigma_engine.save_package_to_disk(pkg)
                        st.session_state["last_pkg"] = pkg
                        st.session_state["tune_notice"] = f"Updated project name to **{pkg.project_name}**."
                        st.rerun()

                if pkg.rules:
                    nav_json = sigma_engine.build_navigator_layer(pkg)
                    st.download_button(
                        label="ATT&CK (.json)",
                        data=nav_json,
                        file_name=f"{pkg.campaign_slug}_navigator_layer.json",
                        mime="application/json",
                        icon=":material/map:",
                        key=f"proj_dl_nav_{pkg.campaign_slug}",
                    )
                    zip_bytes = cached_build_zip_bundle(pkg.model_dump_json(), target_siem, pipeline)
                    st.download_button(
                        label="Download (.zip)",
                        data=zip_bytes,
                        file_name=f"{pkg.campaign_slug}_{target_siem}.zip",
                        mime="application/zip",
                        icon=":material/archive:",
                        type="primary",
                        key=f"proj_dl_zip_{pkg.campaign_slug}",
                    )

    # --- 3-Step Project Navigation Bar ---
    tab_key = f"proj_tab_{pkg.campaign_slug}"
    if "_pending_project_tab" in st.session_state:
        st.session_state[tab_key] = st.session_state.pop("_pending_project_tab")
    if st.session_state.get(tab_key) not in PROJECT_TABS:
        st.session_state[tab_key] = "3. Detections" if pkg.rules else "1. Sources"

    chosen_tab = st.segmented_control(
        "Project workflow step",
        options=PROJECT_TABS,
        key=tab_key,
        label_visibility="collapsed",
    )
    active_tab = chosen_tab or PROJECT_TABS[0]

    if active_tab == "1. Sources":
        _render_project_sources_tab(pkg, active_model)
    elif active_tab == "2. Intel & IOCs":
        _render_project_intel_tab(pkg, target_siem)
    else:
        render_detections_section(pkg, target_siem, pipeline, active_model)
