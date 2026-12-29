"""Personal Rule Library view: search/filters, inline status & bulk actions, diff/history/undo, and exports."""

from __future__ import annotations

import hashlib

import pandas as pd
import streamlit as st

import dry_run
import rule_library
import sigma_engine
from ui.dialogs import show_import_rule_dialog
from ui.dry_run_widgets import (
    render_atomic_red_team_ideas,
    render_library_dry_run_tester,
    render_sigmahq_overlap,
)
from ui.shared import (
    cached_convert_sigma_yaml,
    cached_rule_quality,
    cached_siem_targets,
    format_status_label,
    library_rule_to_item,
    quality_badge_color,
    render_siem_query_panel,
    render_yaml_diff_panel,
    status_badge_color,
)


def render_rule_library_view(target_siem: str, pipeline: str, active_model: str) -> None:
    """Render the personal Rule library view with search, inline status, bulk actions, diffs, and history."""
    if st.session_state.get("lib_notice"):
        st.success(st.session_state["lib_notice"], icon=":material/check_circle:")
        st.session_state["lib_notice"] = None
    if st.session_state.get("lib_warning"):
        st.warning(st.session_state["lib_warning"], icon=":material/warning:")
        st.session_state["lib_warning"] = None
    if st.session_state.get("_lib_toast"):
        st.toast(st.session_state.pop("_lib_toast"), icon=":material/check_circle:")

    all_rules = rule_library.load_library()

    # --- Top Library Header & Action Toolbar ---
    with st.container(border=True):
        top_l, top_r = st.columns([2.2, 2.5], vertical_alignment="center")
        with top_l:
            st.subheader("Rule library", anchor=False)
            st.caption(f"{len(all_rules)} saved rule(s) · `output/rule_library/`")
        with top_r:
            with st.container(horizontal=True, horizontal_alignment="right"):
                if st.button("Import / New rule", icon=":material/add:", key="lib_open_import_btn"):
                    show_import_rule_dialog()
                run_all_clicked = st.button(
                    "Run all tests",
                    icon=":material/verified:",
                    disabled=not all_rules,
                    key="lib_run_all_tests_btn",
                    help="Locally runs all saved dry-run regression fixtures across your filtered rules (zero AI cost).",
                )

    if not all_rules:
        with st.container(border=True):
            st.markdown("**Your Rule library is empty**")
            st.caption(
                "Save curated rules from any **Detection pack** using **Save to library**, "
                "or click **Import / New rule** above to upload a `.yml` file or author one from scratch."
            )
        return

    # --- Filter & Search Bar ---
    all_phases = sorted({r.kill_chain_phase for r in all_rules if r.kill_chain_phase})
    all_levels = sorted({r.level for r in all_rules if r.level})
    all_tags = sorted({t for r in all_rules for t in r.custom_tags})

    with st.container(border=True):
        search_q = st.text_input(
            "Search library rules",
            placeholder="Search by title, MITRE technique, YAML content, tags, notes, or source campaign...",
            label_visibility="collapsed",
            key="lib_search_q",
        )
        f1, f2, f3, f4 = st.columns(4)
        with f1:
            sel_statuses = st.multiselect(
                "Status",
                options=rule_library.RULE_STATUSES,
                format_func=format_status_label,
                key="lib_filter_status",
            )
        with f2:
            sel_phases = st.multiselect("Phase / Tactic", options=all_phases, key="lib_filter_phase")
        with f3:
            sel_levels = st.multiselect("Severity", options=all_levels, key="lib_filter_level")
        with f4:
            sel_tags = st.multiselect("Custom tags", options=all_tags, key="lib_filter_tags")

    filtered_rules = rule_library.filter_library_rules(
        all_rules,
        query=search_q,
        phases=sel_phases,
        statuses=sel_statuses,
        levels=sel_levels,
        tags=sel_tags,
    )

    # Export toolbar for the active filtered selection
    exp_l, exp_r = st.columns([2.2, 2.2], vertical_alignment="center")
    with exp_l:
        st.caption(f"Showing **{len(filtered_rules)}** of **{len(all_rules)}** rule(s)")
    with exp_r:
        if filtered_rules:
            with st.container(horizontal=True, horizontal_alignment="right"):
                nav_json = rule_library.build_library_navigator_layer(filtered_rules)
                st.download_button(
                    label=f"ATT&CK ({len(filtered_rules)})",
                    data=nav_json,
                    file_name="strata_rule_library_navigator.json",
                    mime="application/json",
                    icon=":material/map:",
                    key="lib_dl_nav_btn",
                )
                zip_bytes = rule_library.build_library_zip_bundle(
                    filtered_rules,
                    target_siem,
                    pipeline,
                    query_compiler=cached_convert_sigma_yaml,
                )
                st.download_button(
                    label="Export filtered (.zip)",
                    data=zip_bytes,
                    file_name=f"strata_rule_library_{target_siem}.zip",
                    mime="application/zip",
                    icon=":material/archive:",
                    key="lib_dl_zip_btn",
                )
                with st.popover("Git / CI export", icon=":material/integration_instructions:"):
                    st.markdown("**Detection-as-Code Git / CI repo**")
                    st.caption(
                        "Exports filtered rules, saved regression fixtures, multi-SIEM queries, "
                        "standalone `scripts/run_regression.py`, and `.github/workflows/sigma-ci.yml`."
                    )
                    all_siems = cached_siem_targets()
                    default_ci_siems = list(dict.fromkeys([target_siem] + [t for t in ("lucene", "splunk") if t in all_siems]))[:3]
                    ci_siems = st.multiselect(
                        "Include compiled SIEM queries for",
                        options=all_siems,
                        default=default_ci_siems,
                        key="lib_git_ci_siems",
                    )
                    repo_slug = st.text_input(
                        "Repository name",
                        value="strata-detections",
                        key="lib_git_ci_repo_name",
                    )
                    ci_zip = rule_library.build_git_ci_repo_bundle(
                        filtered_rules,
                        siem_targets=ci_siems or [target_siem],
                        query_compiler=cached_convert_sigma_yaml,
                        repo_name=(repo_slug.strip() or "strata-detections"),
                    )
                    st.download_button(
                        label=f"Download Git / CI repo ({len(filtered_rules)} rules)",
                        data=ci_zip,
                        file_name=f"{sigma_engine.sanitize_slug(repo_slug, 'strata_detections')}_ci_repo.zip",
                        mime="application/zip",
                        icon=":material/download:",
                        type="primary",
                        width="stretch",
                        key="lib_dl_git_ci_btn",
                    )

    if run_all_clicked:
        st.session_state["lib_bulk_test_res"] = rule_library.run_all_library_regression_tests(filtered_rules)

    if st.session_state.get("lib_bulk_test_res"):
        bulk = st.session_state["lib_bulk_test_res"]
        with st.container(border=True):
            bh1, bh2 = st.columns([3, 1], vertical_alignment="center")
            with bh1:
                st.markdown(
                    f"**Library regression health:** `{bulk['passed']} passed` · `{bulk['failed']} failed` · "
                    f"`{bulk['no_fixture']} no fixture`"
                )
            with bh2:
                if st.button("Dismiss", key="lib_dismiss_bulk_btn", width="stretch"):
                    st.session_state["lib_bulk_test_res"] = None
                    st.rerun()
            st.dataframe(
                bulk["rows"],
                width="stretch",
                hide_index=True,
                alt="Bulk local regression test results across filtered Rule library entries",
            )

    if not filtered_rules:
        st.info("No saved rules match your current search or filter criteria.", icon=":material/filter_list:")
        return

    # --- Filtered Rules Overview Table (Inline Status + Multi-Row Select for Bulk Actions) ---
    qualities = [cached_rule_quality(r.sigma_rule_yaml) for r in filtered_rules]
    filtered_ids = [r.library_id for r in filtered_rules]
    table_df = pd.DataFrame(
        [
            {
                "Select": False,
                "Title": r.title,
                "Status": r.status if r.status in rule_library.RULE_STATUSES else "Draft",
                "Phase": r.kill_chain_phase,
                "Severity": r.level.title(),
                "Quality": f"{qualities[i]['score']}/100 ({qualities[i]['grade']})",
                "Tags": list(r.custom_tags),
                "Source": r.source_campaign,
                "Fixture": "Yes" if rule_library.load_library_fixture(r.library_id) is not None else "—",
            }
            for i, r in enumerate(filtered_rules)
        ],
        index=filtered_ids,
    )

    state_sig = hashlib.sha1(
        "|".join(f"{r.library_id}:{r.status}:{','.join(r.custom_tags)}" for r in filtered_rules).encode("utf-8")
    ).hexdigest()[:10]
    editor_ver = st.session_state.setdefault("_lib_table_ver", 0)
    st.caption(
        "Tip: click any **Status** cell to update lifecycle status immediately, or check **Select** on multiple rows for bulk actions."
    )
    edited_df = st.data_editor(
        table_df,
        width="stretch",
        hide_index=True,
        num_rows="fixed",
        disabled=["Title", "Phase", "Severity", "Quality", "Tags", "Source", "Fixture"],
        column_config={
            "Select": st.column_config.CheckboxColumn(
                "Select",
                width="small",
                help="Check rules to apply bulk status, tag, or delete actions.",
            ),
            "Status": st.column_config.SelectboxColumn(
                "Status",
                options=rule_library.RULE_STATUSES,
                format_func=format_status_label,
                required=True,
                width="small",
                help="Click to change lifecycle status and auto-save.",
            ),
            "Tags": st.column_config.MultiselectColumn(
                "Tags",
                color="#6366F1",
                disabled=True,
            ),
        },
        key=f"lib_rules_editor_{editor_ver}_{state_sig}",
        alt="Filtered Rule library catalog with row selection checkboxes, inline-editable color-coded lifecycle status, tactic phase, severity, quality score, tags, source campaign, and fixture presence",
    )

    # 1. Handle immediate single-cell inline Status edits
    status_updates: list[tuple[rule_library.LibraryRule, str]] = []
    for rule_obj in filtered_rules:
        if rule_obj.library_id in edited_df.index:
            new_st = str(edited_df.loc[rule_obj.library_id, "Status"])
            if new_st in rule_library.RULE_STATUSES and new_st != rule_obj.status:
                status_updates.append((rule_obj, new_st))

    if status_updates:
        for rule_obj, new_st in status_updates:
            rule_library.update_library_rule(rule_obj.model_copy(update={"status": new_st}))
        st.session_state["_lib_table_ver"] = editor_ver + 1
        if len(status_updates) == 1:
            r_obj, new_st = status_updates[0]
            st.session_state["_lib_toast"] = f"{r_obj.title} → {format_status_label(new_st)}"
        else:
            st.session_state["_lib_toast"] = f"Updated lifecycle status on {len(status_updates)} rules."
        st.rerun()

    # 2. Bulk Actions Toolbar (shown whenever 1+ rows are checked)
    checked_ids = [
        lid
        for lid in filtered_ids
        if lid in edited_df.index and bool(edited_df.loc[lid, "Select"])
    ]
    if checked_ids:
        with st.container(border=True):
            st.markdown(f"**Bulk actions** ({len(checked_ids)} rule(s) selected)")
            ba1, ba2, ba3 = st.columns([1.2, 1.8, 1.3], vertical_alignment="bottom")
            with ba1:
                bulk_status = st.selectbox(
                    "Set status",
                    options=rule_library.RULE_STATUSES,
                    format_func=format_status_label,
                    key="lib_bulk_status_pick",
                )
                if st.button(
                    "Apply status",
                    icon=":material/published_with_changes:",
                    width="stretch",
                    key="lib_bulk_apply_status_btn",
                ):
                    cnt = rule_library.bulk_update_library_rules(checked_ids, status=bulk_status)
                    st.session_state["_lib_table_ver"] = editor_ver + 1
                    st.session_state["_lib_toast"] = (
                        f"Updated {cnt} rule(s) → {format_status_label(bulk_status)}"
                        if cnt
                        else "Selected rules already have that status."
                    )
                    st.rerun()

            with ba2:
                saved_tag_opts = rule_library.load_saved_tags()
                bulk_tags = st.multiselect(
                    "Add or remove tags",
                    options=saved_tag_opts,
                    accept_new_options=True,
                    filter_mode="fuzzy",
                    placeholder="Select saved tags or type new tags...",
                    key="lib_bulk_tags_pick",
                )
                tb1, tb2 = st.columns(2)
                with tb1:
                    if st.button(
                        "Add tags",
                        icon=":material/label:",
                        width="stretch",
                        disabled=not bulk_tags,
                        key="lib_bulk_add_tags_btn",
                    ):
                        cnt = rule_library.bulk_update_library_rules(checked_ids, add_tags=bulk_tags)
                        st.session_state["_lib_table_ver"] = editor_ver + 1
                        st.session_state["_lib_toast"] = f"Added tags to {cnt} rule(s)."
                        st.rerun()
                with tb2:
                    if st.button(
                        "Remove tags",
                        icon=":material/label_off:",
                        width="stretch",
                        disabled=not bulk_tags,
                        key="lib_bulk_rm_tags_btn",
                    ):
                        cnt = rule_library.bulk_update_library_rules(checked_ids, remove_tags=bulk_tags)
                        st.session_state["_lib_table_ver"] = editor_ver + 1
                        st.session_state["_lib_toast"] = f"Removed tags from {cnt} rule(s)."
                        st.rerun()

            with ba3:
                confirm_bulk_del = st.toggle(
                    "Confirm bulk delete",
                    value=False,
                    key="lib_bulk_confirm_del",
                )
                if st.button(
                    f"Delete ({len(checked_ids)})",
                    icon=":material/delete:",
                    width="stretch",
                    disabled=not confirm_bulk_del,
                    key="lib_bulk_del_btn",
                ):
                    removed = rule_library.bulk_delete_library_rules(checked_ids)
                    st.session_state["_lib_table_ver"] = editor_ver + 1
                    st.session_state["lib_notice"] = f"Deleted {removed} rule(s) from your Rule library."
                    st.session_state.pop("lib_selected_id", None)
                    st.rerun()

    # --- Selected Library Rule Workbench ---
    if "_pending_lib_select" in st.session_state:
        pending_id = st.session_state.pop("_pending_lib_select")
        if pending_id in filtered_ids:
            st.session_state["lib_selected_id"] = pending_id
    if st.session_state.get("lib_selected_id") not in filtered_ids:
        st.session_state["lib_selected_id"] = filtered_ids[0]

    label_map = {
        r.library_id: f"{format_status_label(r.status)} · {r.title} · {r.mitre_technique}"
        for r in filtered_rules
    }
    selected_id = st.selectbox(
        "Select library rule to inspect",
        options=filtered_ids,
        format_func=lambda lid: label_map[lid],
        key="lib_selected_id",
    )
    sel_idx = filtered_ids.index(selected_id)
    rule = filtered_rules[sel_idx]
    quality = qualities[sel_idx]

    with st.container(border=True):
        st.markdown(f"#### {rule.title}")
        with st.container(horizontal=True):
            st.badge(rule.status, color=status_badge_color(rule.status))
            st.badge(rule.kill_chain_phase, color="blue")
            st.badge(f"Severity: {rule.level.title()}", color="gray")
            st.badge(
                f"Quality {quality['score']}/100 ({quality['grade']})",
                color=quality_badge_color(quality["grade"]),
            )
            st.badge(f"Source: {rule.source_campaign}", color="gray")
            if rule.history:
                st.badge(f"{len(rule.history)} rev(s)", color="gray")
            for tag in rule.custom_tags:
                st.badge(f"#{tag}", color="violet")

        if quality["warnings"]:
            st.warning(
                "Quality advisories:\n" + "\n".join(f"- {w}" for w in quality["warnings"]),
                icon=":material/warning:",
            )

        ltab_over, ltab_meta, ltab_edit, ltab_dry = st.tabs(
            ["Overview & query", "Metadata & tags", "Edit & tune", "Dry-run test"]
        )

        with ltab_over:
            col_l, col_r = st.columns([1, 1.2], gap="medium")
            with col_l:
                st.markdown("**MITRE ATT&CK**")
                st.write(rule.mitre_technique)

                if rule.hunt_hypothesis:
                    st.markdown("**Hunt hypothesis**")
                    st.write(rule.hunt_hypothesis)

                if rule.notes:
                    st.markdown("**Analyst notes**")
                    st.write(rule.notes)

                if rule.required_telemetry:
                    st.markdown("**Required telemetry**")
                    for tel in rule.required_telemetry:
                        st.markdown(f"- {tel}")

                if rule.false_positives:
                    st.markdown("**Expected false positives**")
                    for fp in rule.false_positives:
                        st.markdown(f"- {fp}")

                render_sigmahq_overlap(900 + sel_idx, library_rule_to_item(rule))
                render_atomic_red_team_ideas(900 + sel_idx, library_rule_to_item(rule))

            with col_r:
                render_siem_query_panel(
                    rule.sigma_rule_yaml,
                    target_siem,
                    pipeline,
                    key_prefix=f"lib_{rule.library_id}",
                )

                st.markdown("**Validated Sigma YAML**")
                st.code(rule.sigma_rule_yaml, language="yaml")
                st.download_button(
                    label=f"Download {rule.library_id}.yml",
                    data=rule.sigma_rule_yaml,
                    file_name=f"{rule.library_id}.yml",
                    mime="text/yaml",
                    icon=":material/download:",
                    key=f"lib_dl_yml_{rule.library_id}",
                )

        with ltab_meta:
            m_c1, m_c2 = st.columns(2)
            with m_c1:
                new_status = st.selectbox(
                    "Lifecycle status",
                    options=rule_library.RULE_STATUSES,
                    index=rule_library.RULE_STATUSES.index(rule.status) if rule.status in rule_library.RULE_STATUSES else 0,
                    format_func=format_status_label,
                    key=f"lib_meta_status_{rule.library_id}_{rule.status}",
                )
                new_phase = st.text_input(
                    "Kill-chain phase / tactic",
                    value=rule.kill_chain_phase,
                    key=f"lib_meta_phase_{rule.library_id}",
                )
                new_source = st.text_input(
                    "Source campaign / origin",
                    value=rule.source_campaign,
                    key=f"lib_meta_source_{rule.library_id}",
                )
            with m_c2:
                tag_options = sorted(set(rule_library.load_saved_tags()) | set(rule.custom_tags))
                new_tags_list = st.multiselect(
                    "Custom tags",
                    options=tag_options,
                    default=list(rule.custom_tags),
                    accept_new_options=True,
                    filter_mode="fuzzy",
                    placeholder="Type to search saved tags or press Enter to add a new tag...",
                    key=f"lib_meta_tags_{rule.library_id}",
                )
                new_tech = st.text_input(
                    "MITRE ATT&CK technique",
                    value=rule.mitre_technique,
                    key=f"lib_meta_tech_{rule.library_id}",
                )
                st.caption(f"Created: `{rule.created_at}` · Last updated: `{rule.updated_at}`")

            new_notes = st.text_area(
                "Analyst notes",
                value=rule.notes,
                height=110,
                placeholder="Environment tuning notes, lab verification details, or SIEM deployment references...",
                key=f"lib_meta_notes_{rule.library_id}",
            )

            btn_save_col, btn_del_col = st.columns([1.4, 2.2], vertical_alignment="center")
            with btn_save_col:
                if st.button(
                    "Save metadata",
                    icon=":material/save:",
                    type="primary",
                    width="stretch",
                    key=f"lib_save_meta_btn_{rule.library_id}",
                ):
                    updated_obj = rule.model_copy(
                        update={
                            "status": new_status,
                            "custom_tags": rule_library.normalize_tags(new_tags_list),
                            "kill_chain_phase": new_phase.strip() or rule.kill_chain_phase,
                            "mitre_technique": new_tech.strip() or rule.mitre_technique,
                            "source_campaign": new_source.strip() or rule.source_campaign,
                            "notes": new_notes.strip(),
                        }
                    )
                    rule_library.update_library_rule(updated_obj)
                    st.session_state["lib_notice"] = f"Updated metadata for **{rule.title}**."
                    st.rerun()
            with btn_del_col:
                with st.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
                    confirm_del = st.toggle(
                        "Confirm delete",
                        value=False,
                        key=f"lib_confirm_del_{rule.library_id}",
                    )
                    if st.button(
                        "Delete rule",
                        icon=":material/delete:",
                        disabled=not confirm_del,
                        key=f"lib_delete_btn_{rule.library_id}",
                    ):
                        rule_library.delete_library_rule(rule.library_id)
                        st.session_state["lib_notice"] = f"Deleted **{rule.title}** from Rule library."
                        st.session_state.pop("lib_selected_id", None)
                        st.rerun()

        with ltab_edit:
            ly_key = f"lib_yaml_editor_{rule.library_id}"
            ly_pend = f"_pending_lib_yaml_{rule.library_id}"
            lib_diff_key = f"_lib_last_diff_{rule.library_id}"

            # Immediate before/after diff + quick Undo right after an edit or AI tune
            last_diff = st.session_state.get(lib_diff_key)
            if last_diff and last_diff.get("new") == rule.sigma_rule_yaml:
                render_yaml_diff_panel(
                    last_diff["old"],
                    last_diff["new"],
                    title=f"Last change ({last_diff.get('reason', 'YAML edit')})",
                    from_label="previous.yml",
                    to_label="current.yml",
                    expanded=True,
                )
                with st.container(horizontal=True):
                    if rule.history and st.button(
                        "Undo last change",
                        icon=":material/undo:",
                        key=f"lib_undo_btn_{rule.library_id}",
                    ):
                        restored, r_msg = rule_library.restore_library_rule_revision(rule.library_id, 0)
                        if restored:
                            st.session_state[ly_pend] = restored.sigma_rule_yaml
                            st.session_state.pop(lib_diff_key, None)
                            st.session_state["lib_notice"] = f"Reverted **{restored.title}** to its previous YAML."
                            st.rerun()
                        else:
                            st.error(r_msg, icon=":material/error:")
                    if st.button("Dismiss diff", key=f"lib_dismiss_diff_{rule.library_id}"):
                        st.session_state.pop(lib_diff_key, None)
                        st.rerun()

            ed_col, tu_col = st.columns([1.2, 1], gap="medium")
            with ed_col:
                st.markdown("**Manual YAML editor** (zero AI cost)")
                if ly_pend in st.session_state:
                    st.session_state[ly_key] = st.session_state.pop(ly_pend)
                st.session_state.setdefault(ly_key, rule.sigma_rule_yaml)
                edited_yaml = st.text_area(
                    "Edit library Sigma YAML",
                    height=300,
                    key=ly_key,
                    label_visibility="collapsed",
                )
                if st.button(
                    "Validate & save YAML",
                    icon=":material/check:",
                    type="primary",
                    key=f"lib_save_yaml_btn_{rule.library_id}",
                ):
                    prev_yaml = rule.sigma_rule_yaml
                    cleaned = sigma_engine.normalize_sigma_yaml(edited_yaml)
                    is_valid, check_msg = sigma_engine.validate_sigma_yaml(cleaned)
                    if not is_valid:
                        st.error(f"`sigma check` failed:\n{check_msg}", icon=":material/error:")
                    else:
                        updated_obj = rule_library.update_library_rule(
                            rule.model_copy(update={"sigma_rule_yaml": cleaned}),
                            revision_reason="Before manual YAML edit",
                        )
                        if prev_yaml.strip() != updated_obj.sigma_rule_yaml.strip():
                            st.session_state[lib_diff_key] = {
                                "old": prev_yaml,
                                "new": updated_obj.sigma_rule_yaml,
                                "reason": "Manual edit",
                            }
                        notice = f"Validated and saved **{updated_obj.title}**."
                        saved_fix = rule_library.load_library_fixture(rule.library_id)
                        if saved_fix is not None:
                            reg = dry_run.run_rule_regression_tests(cleaned, saved_fix)
                            if reg["passed"]:
                                notice += (
                                    f" Regression suite passed ({reg['attack_passed']}/{reg['attack_total']} attack, "
                                    f"{reg['benign_passed']}/{reg['benign_total']} benign)."
                                )
                            else:
                                st.session_state["lib_warning"] = (
                                    f"Regression alert on `{rule.library_id}`: " + " | ".join(reg["failures"])
                                )
                        st.session_state["lib_notice"] = notice
                        st.rerun()

            with tu_col:
                st.markdown("**AI false-positive tuning**")
                st.caption(
                    f"Describe legitimate tools, parent processes, or paths to exclude. "
                    f"Vertex AI (`{active_model}`) updates the YAML, re-validates via `sigma check`, "
                    "saves a revision snapshot, and runs saved fixtures."
                )
                lib_tune_input = st.text_area(
                    "Describe legitimate activity or paths to exclude",
                    key=f"lib_tune_input_{rule.library_id}",
                    height=140,
                    label_visibility="collapsed",
                    placeholder="e.g., Exclude ParentImage ending in services.exe or C:\\Program Files\\LegitApp\\",
                )
                if st.button(
                    "Apply tuning & re-validate",
                    icon=":material/tune:",
                    disabled=not lib_tune_input.strip(),
                    key=f"lib_tune_btn_{rule.library_id}",
                ):
                    prev_yaml = rule.sigma_rule_yaml
                    with st.spinner(f"Tuning {rule.library_id}.yml with {active_model}..."):
                        tuned_item, tune_msg = sigma_engine.tune_single_rule(
                            library_rule_to_item(rule), lib_tune_input, model_name=active_model
                        )
                        if tuned_item:
                            updated_obj = rule_library.update_library_rule(
                                rule.model_copy(
                                    update={
                                        "sigma_rule_yaml": tuned_item.sigma_rule_yaml,
                                        "false_positives": list(tuned_item.false_positives),
                                    }
                                ),
                                revision_reason=f"Before AI tuning ({active_model})",
                            )
                            st.session_state[ly_pend] = updated_obj.sigma_rule_yaml
                            if prev_yaml.strip() != updated_obj.sigma_rule_yaml.strip():
                                st.session_state[lib_diff_key] = {
                                    "old": prev_yaml,
                                    "new": updated_obj.sigma_rule_yaml,
                                    "reason": f"AI tuning ({active_model})",
                                }
                            notice = f"Tuned, validated, and saved **{updated_obj.title}**."
                            saved_fix = rule_library.load_library_fixture(rule.library_id)
                            if saved_fix is not None:
                                reg = dry_run.run_rule_regression_tests(updated_obj.sigma_rule_yaml, saved_fix)
                                if reg["passed"]:
                                    notice += (
                                        f" Regression suite passed ({reg['attack_passed']}/{reg['attack_total']} attack, "
                                        f"{reg['benign_passed']}/{reg['benign_total']} benign)."
                                    )
                                else:
                                    st.session_state["lib_warning"] = (
                                        f"Regression alert on `{rule.library_id}`: " + " | ".join(reg["failures"])
                                    )
                            st.session_state["lib_notice"] = notice
                            st.rerun()
                        else:
                            st.error(tune_msg, icon=":material/error:")

            # --- Revision History & One-Click Restore ---
            if rule.history:
                st.space("small")
                with st.expander(f"Revision history ({len(rule.history)} saved snapshot(s))", expanded=False):
                    rev_labels = [
                        f"#{i + 1} · {rev.saved_at} · {rev.reason}"
                        for i, rev in enumerate(rule.history)
                    ]
                    rc1, rc2 = st.columns([2.6, 1.2], vertical_alignment="bottom")
                    with rc1:
                        picked_rev_idx = st.selectbox(
                            "Select previous YAML snapshot to inspect or restore",
                            options=range(len(rule.history)),
                            format_func=lambda i: rev_labels[i],
                            key=f"lib_rev_pick_{rule.library_id}",
                        )
                    with rc2:
                        if st.button(
                            "Restore snapshot",
                            icon=":material/history:",
                            width="stretch",
                            key=f"lib_rev_restore_btn_{rule.library_id}",
                        ):
                            restored, r_msg = rule_library.restore_library_rule_revision(
                                rule.library_id, picked_rev_idx
                            )
                            if restored:
                                st.session_state[ly_pend] = restored.sigma_rule_yaml
                                notice = f"Restored snapshot #{picked_rev_idx + 1} for **{restored.title}**."
                                saved_fix = rule_library.load_library_fixture(rule.library_id)
                                if saved_fix is not None:
                                    reg = dry_run.run_rule_regression_tests(restored.sigma_rule_yaml, saved_fix)
                                    if not reg["passed"]:
                                        st.session_state["lib_warning"] = (
                                            f"Regression alert after restore on `{rule.library_id}`: "
                                            + " | ".join(reg["failures"])
                                        )
                                st.session_state["lib_notice"] = notice
                                st.rerun()
                            else:
                                st.error(r_msg, icon=":material/error:")

                    chosen_rev = rule.history[picked_rev_idx]
                    rev_diff = sigma_engine.compute_yaml_diff(
                        chosen_rev.sigma_rule_yaml,
                        rule.sigma_rule_yaml,
                        from_label=f"snapshot_{picked_rev_idx + 1}.yml",
                        to_label="current.yml",
                    )
                    if rev_diff:
                        st.code(rev_diff, language="diff", wrap_lines=True)
                    else:
                        st.caption("This snapshot is identical to the current YAML.")

        with ltab_dry:
            render_library_dry_run_tester(rule, model_name=active_model)
