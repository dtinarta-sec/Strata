"""Personal Rule Library view: two-level Catalog -> Focused Rule Detail navigation."""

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


_SORT_OPTIONS = [
    "Newest updated",
    "Title (A–Z)",
    "Quality (highest)",
    "Severity (highest)",
]
_SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}


def _short_mitre_phase(rule: rule_library.LibraryRule) -> str:
    """Compact `T1046 · Discovery` label for scannable catalog rows."""
    tech_code = (rule.mitre_technique or "").split(" - ")[0].split(" ")[0].strip()
    phase = (rule.kill_chain_phase or "").strip()
    if tech_code and phase:
        return f"{tech_code} · {phase}"
    return tech_code or phase or "—"


def _sort_library_rules(rules: list[rule_library.LibraryRule], sort_by: str) -> list[rule_library.LibraryRule]:
    """Order filtered rules cleanly according to the active catalog sort selector."""
    if sort_by == "Title (A–Z)":
        return sorted(rules, key=lambda r: (r.title or "").lower())
    if sort_by == "Quality (highest)":
        return sorted(
            rules,
            key=lambda r: (-int(cached_rule_quality(r.sigma_rule_yaml)["score"]), (r.title or "").lower()),
        )
    if sort_by == "Severity (highest)":
        return sorted(
            rules,
            key=lambda r: (-_SEVERITY_RANK.get((r.level or "").lower(), 0), (r.title or "").lower()),
        )
    # Default: Newest updated (already sorted descending by updated_at from load_library)
    return sorted(rules, key=lambda r: (r.updated_at or "", r.created_at or ""), reverse=True)


def _apply_pending_filter_reset() -> None:
    """Safely clear catalog filter keys before widgets instantiate."""
    if st.session_state.pop("_pending_lib_clear_filters", False):
        st.session_state["lib_search_q"] = ""
        st.session_state["lib_status_pill"] = "All"
        st.session_state["lib_filter_phase"] = []
        st.session_state["lib_filter_level"] = []
        st.session_state["lib_filter_tags"] = []


def _get_filtered_rules(all_rules: list[rule_library.LibraryRule]) -> list[rule_library.LibraryRule]:
    """Apply the active catalog search query, lifecycle pill, popover filters, and sort order."""
    status_pick = st.session_state.get("lib_status_pill") or "All"
    sel_statuses = [status_pick] if status_pick in rule_library.RULE_STATUSES else []
    filtered = rule_library.filter_library_rules(
        all_rules,
        query=st.session_state.get("lib_search_q") or "",
        phases=list(st.session_state.get("lib_filter_phase") or []),
        statuses=sel_statuses,
        levels=list(st.session_state.get("lib_filter_level") or []),
        tags=list(st.session_state.get("lib_filter_tags") or []),
    )
    sort_by = st.session_state.get("lib_sort_by") or _SORT_OPTIONS[0]
    return _sort_library_rules(filtered, sort_by)


def render_rule_library_view(target_siem: str, pipeline: str, active_model: str) -> None:
    """Route cleanly between the Rule Catalog and a focused single-rule Detail page."""
    _apply_pending_filter_reset()

    if st.session_state.get("lib_notice"):
        st.success(st.session_state["lib_notice"], icon=":material/check_circle:")
        st.session_state["lib_notice"] = None
    if st.session_state.get("lib_warning"):
        st.warning(st.session_state["lib_warning"], icon=":material/warning:")
        st.session_state["lib_warning"] = None
    if st.session_state.get("_lib_toast"):
        st.toast(st.session_state.pop("_lib_toast"), icon=":material/check_circle:")

    all_rules = rule_library.load_library()
    all_by_id = {r.library_id: r for r in all_rules}

    # Support queued direct opens (e.g. right after importing or creating a rule)
    if "_pending_lib_select" in st.session_state:
        pending_id = st.session_state.pop("_pending_lib_select")
        if pending_id in all_by_id:
            st.session_state["lib_open_rule_id"] = pending_id

    open_id = st.session_state.get("lib_open_rule_id")
    if open_id and open_id in all_by_id:
        filtered_rules = _get_filtered_rules(all_rules)
        step_list = filtered_rules if any(r.library_id == open_id for r in filtered_rules) else all_rules
        _render_rule_detail(all_by_id[open_id], step_list, target_siem, pipeline, active_model)
        return

    # Clear stale open_id if the rule was deleted
    if open_id is not None:
        st.session_state["lib_open_rule_id"] = None

    _render_rule_catalog(all_rules, target_siem, pipeline)


# =============================================================================
# VIEW 1: CLEAN RULE CATALOG
# =============================================================================
def _render_rule_catalog(
    all_rules: list[rule_library.LibraryRule],
    target_siem: str,
    pipeline: str,
) -> None:
    # Ensure status pill & popover filter keys are valid before computing filtered_rules
    pill_options = ["All", *rule_library.RULE_STATUSES]
    if st.session_state.get("lib_status_pill") not in pill_options:
        st.session_state["lib_status_pill"] = "All"

    all_phases = sorted({r.kill_chain_phase for r in all_rules if r.kill_chain_phase})
    all_levels = sorted({r.level for r in all_rules if r.level})
    all_tags = sorted({t for r in all_rules for t in r.custom_tags})
    for f_key, valid_opts in (
        ("lib_filter_phase", all_phases),
        ("lib_filter_level", all_levels),
        ("lib_filter_tags", all_tags),
    ):
        cur_vals = st.session_state.get(f_key)
        if cur_vals:
            st.session_state[f_key] = [v for v in cur_vals if v in valid_opts]

    filtered_rules = _get_filtered_rules(all_rules) if all_rules else []

    # --- Compact Header Strip ---
    hdr_l, hdr_r = st.columns([2.2, 2.6], vertical_alignment="center")
    with hdr_l:
        st.subheader("Rule library", anchor=False)
        st.caption(
            f"{len(all_rules)} saved rule(s) · Click any rule to inspect, tune, or test"
            if all_rules
            else "Personal detection repository · `output/rule_library/`"
        )
    with hdr_r:
        with st.container(horizontal=True, horizontal_alignment="right"):
            if st.button(
                "Import / New rule",
                icon=":material/add:",
                type="primary",
                key="lib_open_import_btn",
            ):
                show_import_rule_dialog()
            run_all_clicked = st.button(
                "Run tests",
                icon=":material/verified:",
                disabled=not filtered_rules,
                key="lib_run_all_tests_btn",
                help="Locally run saved dry-run regression fixtures across the currently filtered rules (zero AI cost).",
            )
            with st.popover("Export", icon=":material/download:", disabled=not filtered_rules):
                if filtered_rules:
                    st.caption(f"Applies to **{len(filtered_rules)}** currently shown rule(s).")
                    nav_json = rule_library.build_library_navigator_layer(filtered_rules)
                    st.download_button(
                        label=f"ATT&CK Navigator (.json) · {len(filtered_rules)}",
                        data=nav_json,
                        file_name="strata_rule_library_navigator.json",
                        mime="application/json",
                        icon=":material/map:",
                        width="stretch",
                        key="lib_dl_nav_btn",
                    )
                    zip_bytes = rule_library.build_library_zip_bundle(
                        filtered_rules,
                        target_siem,
                        pipeline,
                        query_compiler=cached_convert_sigma_yaml,
                    )
                    st.download_button(
                        label=f"SIEM & YAML bundle (.zip) · {target_siem}",
                        data=zip_bytes,
                        file_name=f"strata_rule_library_{target_siem}.zip",
                        mime="application/zip",
                        icon=":material/archive:",
                        width="stretch",
                        key="lib_dl_zip_btn",
                    )
                    st.divider()
                    st.markdown("**Detection-as-Code Git / CI repo**")
                    st.caption("Includes rules, regression fixtures, multi-SIEM queries, and GitHub Actions CI.")
                    all_siems = cached_siem_targets()
                    default_ci_siems = list(
                        dict.fromkeys([target_siem] + [t for t in ("lucene", "splunk") if t in all_siems])
                    )[:3]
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
                        icon=":material/integration_instructions:",
                        type="primary",
                        width="stretch",
                        key="lib_dl_git_ci_btn",
                    )

    if not all_rules:
        with st.container(border=True):
            st.markdown("**Your Rule library is empty**")
            st.caption(
                "Promote validated rules from any project's **Detections** tab using **Save to library**, "
                "or click **Import / New rule** above to upload a `.yml` file or write one from scratch."
            )
        return

    # --- Lifecycle Status Pills with Live Counts ---
    status_counts = {s: 0 for s in rule_library.RULE_STATUSES}
    for r in all_rules:
        if r.status in status_counts:
            status_counts[r.status] += 1

    def _fmt_pill(opt: str) -> str:
        if opt == "All":
            return f"All ({len(all_rules)})"
        return f"{format_status_label(opt)} ({status_counts.get(opt, 0)})"

    st.pills(
        "Lifecycle filter",
        options=pill_options,
        selection_mode="single",
        required=True,
        format_func=_fmt_pill,
        label_visibility="collapsed",
        key="lib_status_pill",
    )

    # --- Single Clean Toolbar Row: Search + Filters Popover + Edit Table Switch ---
    active_extra_filters = (
        len(st.session_state.get("lib_filter_phase") or [])
        + len(st.session_state.get("lib_filter_level") or [])
        + len(st.session_state.get("lib_filter_tags") or [])
    )
    filter_btn_lbl = f"Filters ({active_extra_filters})" if active_extra_filters else "Filters"

    tb_search, tb_filter, tb_edit = st.columns([3.4, 1.0, 1.05], vertical_alignment="center")
    with tb_search:
        st.text_input(
            "Search library rules",
            placeholder="Search by title, MITRE technique, YAML, tags, notes, or source campaign...",
            label_visibility="collapsed",
            key="lib_search_q",
        )
    with tb_filter:
        with st.popover(filter_btn_lbl, icon=":material/tune:", width="stretch"):
            st.multiselect("Phase / Tactic", options=all_phases, key="lib_filter_phase")
            st.multiselect("Severity", options=all_levels, key="lib_filter_level")
            st.multiselect("Custom tags", options=all_tags, key="lib_filter_tags")
            has_any_filter = bool(
                active_extra_filters
                or (st.session_state.get("lib_search_q") or "").strip()
                or (st.session_state.get("lib_status_pill") or "All") != "All"
            )
            if st.button(
                "Reset all filters",
                icon=":material/restart_alt:",
                disabled=not has_any_filter,
                width="stretch",
                key="lib_clear_filters_btn",
            ):
                st.session_state["_pending_lib_clear_filters"] = True
                st.rerun()
    with tb_edit:
        edit_mode = st.toggle(
            "Edit table",
            value=False,
            key="lib_edit_table_mode",
            help="Turn on to change lifecycle statuses directly in the table or select multiple rows for bulk tagging / deletion.",
        )

    # --- Bulk Local Regression Health Banner (on demand) ---
    if run_all_clicked:
        st.session_state["lib_bulk_test_res"] = rule_library.run_all_library_regression_tests(filtered_rules)

    if st.session_state.get("lib_bulk_test_res"):
        bulk = st.session_state["lib_bulk_test_res"]
        with st.container(border=True):
            bh1, bh2 = st.columns([3.4, 1], vertical_alignment="center")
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
        with st.container(border=True):
            st.markdown("**No rules match these filters**")
            st.caption("Try clearing your search term, status pill, or secondary filters.")
            if st.button("Reset all filters", icon=":material/restart_alt:", key="lib_empty_reset_btn"):
                st.session_state["_pending_lib_clear_filters"] = True
                st.rerun()
        return

    qualities = [cached_rule_quality(r.sigma_rule_yaml) for r in filtered_rules]
    filtered_ids = [r.library_id for r in filtered_rules]

    # --- Default Browse Mode: GitHub-Issues / Linear-Style Clickable Row List ---
    if not edit_mode:
        if st.session_state.get("lib_sort_by") not in _SORT_OPTIONS:
            st.session_state["lib_sort_by"] = _SORT_OPTIONS[0]

        meta_l, meta_r = st.columns([3.2, 1.3], vertical_alignment="center")
        with meta_l:
            st.caption(f"Showing **{len(filtered_rules)}** of **{len(all_rules)}** rule(s)")
        with meta_r:
            st.selectbox(
                "Sort rules",
                options=_SORT_OPTIONS,
                label_visibility="collapsed",
                key="lib_sort_by",
            )

        page_size = 25
        total_pages = max(1, (len(filtered_rules) + page_size - 1) // page_size)
        cur_page = 1
        if total_pages > 1:
            st.session_state["lib_list_page"] = max(
                1, min(int(st.session_state.get("lib_list_page", 1)), total_pages)
            )
            cur_page = int(
                st.number_input(
                    f"Page (1–{total_pages})",
                    min_value=1,
                    max_value=total_pages,
                    step=1,
                    key="lib_list_page",
                )
            )
        start_i = (cur_page - 1) * page_size
        page_rules = filtered_rules[start_i : start_i + page_size]
        page_qualities = qualities[start_i : start_i + page_size]

        with st.container(border=True, gap="xxsmall"):
            for idx_r, (rule_obj, qual) in enumerate(zip(page_rules, page_qualities)):
                if idx_r > 0:
                    st.divider(gap="xxsmall")
                has_fixture = rule_library.load_library_fixture(rule_obj.library_id) is not None
                row_l, row_r = st.columns([4.3, 0.85], vertical_alignment="center")
                with row_l:
                    with st.container(gap="xxsmall"):
                        if st.button(
                            f"**{rule_obj.title}**",
                            type="tertiary",
                            key=f"lib_open_title_{rule_obj.library_id}",
                        ):
                            st.session_state["lib_open_rule_id"] = rule_obj.library_id
                            st.rerun()

                        with st.container(horizontal=True, vertical_alignment="center", gap="xsmall"):
                            st.badge(
                                rule_obj.status if rule_obj.status in rule_library.RULE_STATUSES else "Draft",
                                color=status_badge_color(rule_obj.status),
                            )
                            st.caption(
                                f"{_short_mitre_phase(rule_obj)} · {rule_obj.level.title()} · "
                                f"Quality {qual['score']}/100 ({qual['grade']})",
                                width="content",
                            )
                            if has_fixture:
                                st.badge("Fixture", icon=":material/verified:", color="green")
                            for tag in rule_obj.custom_tags[:4]:
                                st.badge(f"#{tag}", color="violet")
                            if len(rule_obj.custom_tags) > 4:
                                st.caption(f"+{len(rule_obj.custom_tags) - 4}", width="content")

                with row_r:
                    if st.button(
                        "Open",
                        icon=":material/arrow_forward:",
                        icon_position="right",
                        width="stretch",
                        key=f"lib_open_btn_{rule_obj.library_id}",
                    ):
                        st.session_state["lib_open_rule_id"] = rule_obj.library_id
                        st.rerun()
        return

    # --- Edit Table Mode: Inline Status Edits + Multi-Row Bulk Actions ---
    st.caption(
        f"Editing **{len(filtered_rules)}** rule(s) · Click any **Status** cell to auto-save, "
        "or tick **Select** checkboxes for bulk tagging or deletion."
    )
    table_df = pd.DataFrame(
        [
            {
                "Select": False,
                "Title": r.title,
                "Status": r.status if r.status in rule_library.RULE_STATUSES else "Draft",
                "MITRE / Phase": _short_mitre_phase(r),
                "Severity": r.level.title(),
                "Quality": f"{qualities[i]['score']}/100 ({qualities[i]['grade']})",
                "Tags": list(r.custom_tags),
                "Fixture": "✓" if rule_library.load_library_fixture(r.library_id) is not None else "—",
            }
            for i, r in enumerate(filtered_rules)
        ],
        index=filtered_ids,
    )

    state_sig = hashlib.sha1(
        "|".join(f"{r.library_id}:{r.status}:{','.join(r.custom_tags)}" for r in filtered_rules).encode("utf-8")
    ).hexdigest()[:10]
    editor_ver = st.session_state.setdefault("_lib_table_ver", 0)
    edited_df = st.data_editor(
        table_df,
        width="stretch",
        hide_index=True,
        num_rows="fixed",
        disabled=["Title", "MITRE / Phase", "Severity", "Quality", "Tags", "Fixture"],
        column_config={
            "Select": st.column_config.CheckboxColumn(
                "Select",
                width="small",
                help="Check rules to apply bulk status, tag, or delete actions.",
            ),
            "Title": st.column_config.TextColumn("Title", width="large"),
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
        alt="Editable Rule library catalog with row checkboxes and inline-editable color-coded lifecycle status",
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
            bk_l, bk_r = st.columns([3.0, 1.0], vertical_alignment="center")
            with bk_l:
                st.markdown(f"**Bulk actions** ({len(checked_ids)} rule(s) selected)")
            with bk_r:
                if len(checked_ids) == 1 and st.button(
                    "Open rule",
                    icon=":material/open_in_new:",
                    width="stretch",
                    key="lib_bulk_open_single_btn",
                ):
                    st.session_state["lib_open_rule_id"] = checked_ids[0]
                    st.rerun()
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
                    st.session_state["lib_open_rule_id"] = None
                    st.rerun()


# =============================================================================
# VIEW 2: FOCUSED SINGLE-RULE DETAIL WORKSPACE
# =============================================================================
def _render_rule_detail(
    rule: rule_library.LibraryRule,
    step_rules: list[rule_library.LibraryRule],
    target_siem: str,
    pipeline: str,
    active_model: str,
) -> None:
    step_ids = [r.library_id for r in step_rules]
    pos = step_ids.index(rule.library_id) if rule.library_id in step_ids else 0
    quality = cached_rule_quality(rule.sigma_rule_yaml)

    # --- Clean Top Breadcrumb + Prev/Next Stepping Bar ---
    nav_l, nav_r = st.columns([1.8, 2.2], vertical_alignment="center")
    with nav_l:
        if st.button("Back to library", icon=":material/arrow_back:", key="lib_back_to_catalog_btn"):
            st.session_state["lib_open_rule_id"] = None
            st.rerun()
    with nav_r:
        if len(step_ids) > 1:
            with st.container(horizontal=True, horizontal_alignment="right", vertical_alignment="center"):
                st.caption(f"Rule {pos + 1} of {len(step_ids)}")
                if st.button(
                    "Prev",
                    icon=":material/chevron_left:",
                    disabled=pos == 0,
                    key="lib_prev_rule_btn",
                ):
                    st.session_state["lib_open_rule_id"] = step_ids[pos - 1]
                    st.rerun()
                if st.button(
                    "Next",
                    icon=":material/chevron_right:",
                    disabled=pos >= len(step_ids) - 1,
                    key="lib_next_rule_btn",
                ):
                    st.session_state["lib_open_rule_id"] = step_ids[pos + 1]
                    st.rerun()

    # --- Calm Rule Header Card with 1-Click Lifecycle Switcher ---
    with st.container(border=True):
        rh_l, rh_r = st.columns([3.2, 1.2], vertical_alignment="center")
        with rh_l:
            st.subheader(rule.title, anchor=False)
            st.caption(
                f"{rule.mitre_technique} · {rule.kill_chain_phase} · Severity: **{rule.level.title()}** · "
                f"Source: `{rule.source_campaign}`"
            )
            with st.container(horizontal=True):
                st.badge(rule.status, color=status_badge_color(rule.status))
                st.badge(
                    f"Quality {quality['score']}/100 ({quality['grade']})",
                    color=quality_badge_color(quality["grade"]),
                )
                if rule.history:
                    st.badge(f"{len(rule.history)} rev(s)", color="gray")
                for tag in rule.custom_tags:
                    st.badge(f"#{tag}", color="violet")

        with rh_r:
            cur_status_idx = (
                rule_library.RULE_STATUSES.index(rule.status)
                if rule.status in rule_library.RULE_STATUSES
                else 0
            )
            quick_status = st.selectbox(
                "Lifecycle status",
                options=rule_library.RULE_STATUSES,
                index=cur_status_idx,
                format_func=format_status_label,
                key=f"lib_detail_status_{rule.library_id}_{rule.status}",
            )
            if quick_status != rule.status:
                rule_library.update_library_rule(rule.model_copy(update={"status": quick_status}))
                st.session_state["_lib_toast"] = f"{rule.title} → {format_status_label(quick_status)}"
                st.rerun()

    if quality["warnings"]:
        st.warning(
            "Quality advisories:\n" + "\n".join(f"- {w}" for w in quality["warnings"]),
            icon=":material/warning:",
        )

    # --- 4 Workflow-Ordered Tabs ---
    ltab_over, ltab_edit, ltab_dry, ltab_meta = st.tabs(
        ["Overview & query", "Edit & tune", "Dry-run test", "Tags & details"]
    )

    with ltab_over:
        col_l, col_r = st.columns([1, 1.25], gap="medium")
        with col_l:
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

            render_sigmahq_overlap(900 + pos, library_rule_to_item(rule))
            render_atomic_red_team_ideas(900 + pos, library_rule_to_item(rule))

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

    with ltab_edit:
        ly_key = f"lib_yaml_editor_{rule.library_id}"
        ly_pend = f"_pending_lib_yaml_{rule.library_id}"
        lib_diff_key = f"_lib_last_diff_{rule.library_id}"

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

    with ltab_meta:
        m_c1, m_c2 = st.columns(2)
        with m_c1:
            new_phase = st.text_input(
                "Kill-chain phase / tactic",
                value=rule.kill_chain_phase,
                key=f"lib_meta_phase_{rule.library_id}",
            )
            new_tech = st.text_input(
                "MITRE ATT&CK technique",
                value=rule.mitre_technique,
                key=f"lib_meta_tech_{rule.library_id}",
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
            st.caption(f"Created: `{rule.created_at}` · Last updated: `{rule.updated_at}`")
            st.caption(f"Library ID: `{rule.library_id}`")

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
                "Save details",
                icon=":material/save:",
                type="primary",
                width="stretch",
                key=f"lib_save_meta_btn_{rule.library_id}",
            ):
                updated_obj = rule.model_copy(
                    update={
                        "custom_tags": rule_library.normalize_tags(new_tags_list),
                        "kill_chain_phase": new_phase.strip() or rule.kill_chain_phase,
                        "mitre_technique": new_tech.strip() or rule.mitre_technique,
                        "source_campaign": new_source.strip() or rule.source_campaign,
                        "notes": new_notes.strip(),
                    }
                )
                rule_library.update_library_rule(updated_obj)
                st.session_state["lib_notice"] = f"Updated details for **{rule.title}**."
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
                    st.session_state["lib_open_rule_id"] = None
                    st.rerun()
