"""Detection Pack rules workbench: clean rule inspector, diff/undo, tuning, dry-run, and campaign batch testing."""

from __future__ import annotations

import streamlit as st

import dry_run
import sigma_engine
from ui.dialogs import show_save_to_library_dialog
from ui.dry_run_widgets import (
    render_atomic_red_team_ideas,
    render_campaign_dry_run,
    render_dry_run_tester,
    render_sigmahq_overlap,
)
from ui.shared import (
    cached_rule_quality,
    quality_badge_color,
    render_siem_query_panel,
    render_yaml_diff_panel,
)


def render_detections_section(
    pkg: sigma_engine.DetectionPackage,
    target_siem: str,
    pipeline: str,
    active_model: str,
) -> None:
    """Render the clean Detections workbench inside a Project (Rules inspector + Test all rules)."""
    if not pkg.rules:
        with st.container(border=True):
            st.markdown("**No Sigma detections generated yet**")
            st.caption(
                "Add one or more CTI reports under **1. Sources** and click **Generate detection pack** "
                "to draft validated kill-chain Sigma rules for this project."
            )
            if st.button("Go to Sources", icon=":material/arrow_back:", type="primary", key="empty_det_goto_src"):
                st.session_state["_pending_project_tab"] = "1. Sources"
                st.rerun()
        return

    qualities = [cached_rule_quality(r.sigma_rule_yaml) for r in pkg.rules]

    pack_tab_rules, pack_tab_batch = st.tabs([f"Rules ({len(pkg.rules)})", "Test all rules"])

    with pack_tab_rules:
        overview_rows = [
            {
                "#": idx,
                "Phase": r.kill_chain_phase,
                "Technique": r.mitre_technique,
                "Quality": f"{qualities[idx - 1]['score']}/100 ({qualities[idx - 1]['grade']})",
                "Rule file": f"{idx:02d}_{r.rule_slug}.yml",
            }
            for idx, r in enumerate(pkg.rules, start=1)
        ]
        st.dataframe(
            overview_rows,
            width="stretch",
            hide_index=True,
            alt="Kill-chain detection rules overview showing phase, MITRE ATT&CK technique, quality score, and rule filename",
        )

        rule_indices = list(range(len(pkg.rules)))
        rule_labels = {
            i: f"{i + 1}. {pkg.rules[i].kill_chain_phase} · {pkg.rules[i].rule_slug}"
            for i in rule_indices
        }
        selector_key = f"selected_rule_{pkg.campaign_slug}"
        if st.session_state.get(selector_key) not in rule_indices:
            st.session_state[selector_key] = 0

        if len(pkg.rules) <= 5:
            picked = st.segmented_control(
                "Select rule to inspect",
                options=rule_indices,
                format_func=lambda i: rule_labels[i],
                key=selector_key,
            )
            rule_pos = picked if picked is not None else 0
        else:
            rule_pos = st.selectbox(
                "Select rule to inspect",
                options=rule_indices,
                format_func=lambda i: rule_labels[i],
                key=selector_key,
            )

        idx = rule_pos + 1
        rule = pkg.rules[rule_pos]
        quality = qualities[rule_pos]

        with st.container(border=True):
            rh_l, rh_r = st.columns([3.2, 1.2], vertical_alignment="center")
            with rh_l:
                st.markdown(f"#### Rule {idx}: {rule.mitre_technique}")
            with rh_r:
                if st.button(
                    "Save to library",
                    icon=":material/bookmark_add:",
                    width="stretch",
                    key=f"save_to_lib_btn_{pkg.campaign_slug}_{idx}_{rule.rule_slug}",
                ):
                    show_save_to_library_dialog(pkg.campaign_slug, rule)

            with st.container(horizontal=True):
                st.badge(rule.kill_chain_phase, color="blue")
                st.badge(
                    f"Quality {quality['score']}/100 ({quality['grade']})",
                    color=quality_badge_color(quality["grade"]),
                )
                st.badge(f"{idx:02d}_{rule.rule_slug}.yml", color="gray")

            if quality["warnings"]:
                st.warning(
                    "Quality advisories:\n" + "\n".join(f"- {w}" for w in quality["warnings"]),
                    icon=":material/warning:",
                )

            rule_tab_overview, rule_tab_edit, rule_tab_dryrun = st.tabs(
                ["Overview & query", "Edit & tune", "Dry-run test"]
            )

            with rule_tab_overview:
                col_left, col_right = st.columns([1, 1.2], gap="medium")
                with col_left:
                    st.markdown("**Hunt hypothesis**")
                    st.write(rule.hunt_hypothesis)

                    st.markdown("**Required telemetry**")
                    for tel in rule.required_telemetry:
                        st.markdown(f"- {tel}")

                    st.markdown("**Expected false positives**")
                    for fp in rule.false_positives:
                        st.markdown(f"- {fp}")

                    # Progressive disclosure: keep secondary community lookups clean and collapsed until needed
                    with st.expander("Community overlap & purple-team ideas (SigmaHQ · Atomic Red Team)", expanded=False):
                        render_sigmahq_overlap(idx, rule)
                        render_atomic_red_team_ideas(idx, rule)

                with col_right:
                    render_siem_query_panel(
                        rule.sigma_rule_yaml,
                        target_siem,
                        pipeline,
                        key_prefix=f"pack_{pkg.campaign_slug}_{idx}_{rule.rule_slug}",
                    )

                    st.markdown("**Validated Sigma YAML**")
                    st.code(rule.sigma_rule_yaml, language="yaml")
                    st.download_button(
                        label=f"Download {idx:02d}_{rule.rule_slug}.yml",
                        data=rule.sigma_rule_yaml,
                        file_name=f"{idx:02d}_{rule.rule_slug}.yml",
                        mime="text/yaml",
                        icon=":material/download:",
                        key=f"dl_{idx}_{rule.rule_slug}",
                    )

            with rule_tab_edit:
                yaml_editor_key = f"yaml_editor_{idx}_{rule.rule_slug}"
                pending_yaml_key = f"_pending_yaml_{idx}_{rule.rule_slug}"
                diff_key = f"_pack_last_diff_{pkg.campaign_slug}_{idx}_{rule.rule_slug}"

                last_diff = st.session_state.get(diff_key)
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
                        if st.button(
                            "Undo last change",
                            icon=":material/undo:",
                            key=f"pack_undo_btn_{idx}_{rule.rule_slug}",
                        ):
                            prev_yaml = last_diff["old"]
                            st.session_state["last_pkg"].rules[rule_pos].sigma_rule_yaml = prev_yaml
                            st.session_state[pending_yaml_key] = prev_yaml
                            sigma_engine.save_package_to_disk(st.session_state["last_pkg"])
                            st.session_state.pop(diff_key, None)
                            st.session_state["tune_notice"] = (
                                f"Reverted Rule {idx} (`{rule.rule_slug}.yml`) to its previous YAML."
                            )
                            st.rerun()
                        if st.button(
                            "Dismiss diff",
                            key=f"pack_dismiss_diff_{idx}_{rule.rule_slug}",
                        ):
                            st.session_state.pop(diff_key, None)
                            st.rerun()

                edit_col, tune_col = st.columns([1.2, 1], gap="medium")
                with edit_col:
                    st.markdown("**Manual YAML editor** (zero AI cost)")
                    if pending_yaml_key in st.session_state:
                        st.session_state[yaml_editor_key] = st.session_state.pop(pending_yaml_key)
                    st.session_state.setdefault(yaml_editor_key, rule.sigma_rule_yaml)
                    edited_yaml = st.text_area(
                        "Edit Sigma rule YAML",
                        height=300,
                        key=yaml_editor_key,
                        label_visibility="collapsed",
                    )
                    if st.button(
                        "Validate & save YAML",
                        key=f"save_yaml_btn_{idx}_{rule.rule_slug}",
                        icon=":material/check:",
                        type="primary",
                    ):
                        prev_yaml = rule.sigma_rule_yaml
                        cleaned_edit = sigma_engine.normalize_sigma_yaml(edited_yaml)
                        is_valid, check_msg = sigma_engine.validate_sigma_yaml(cleaned_edit)
                        if not is_valid:
                            st.error(f"`sigma check` failed:\n{check_msg}", icon=":material/error:")
                        else:
                            st.session_state["last_pkg"].rules[rule_pos].sigma_rule_yaml = cleaned_edit
                            sigma_engine.save_package_to_disk(st.session_state["last_pkg"])
                            if prev_yaml.strip() != cleaned_edit.strip():
                                st.session_state[diff_key] = {
                                    "old": prev_yaml,
                                    "new": cleaned_edit,
                                    "reason": "Manual edit",
                                }
                            notice = f"Validated and saved Rule {idx} (`{rule.rule_slug}.yml`)."
                            saved_fixture = dry_run.load_rule_fixture(pkg.campaign_slug, rule.rule_slug)
                            if saved_fixture is not None:
                                reg = dry_run.run_rule_regression_tests(cleaned_edit, saved_fixture)
                                if reg["passed"]:
                                    notice += (
                                        f" Regression suite passed ({reg['attack_passed']}/{reg['attack_total']} attack, "
                                        f"{reg['benign_passed']}/{reg['benign_total']} benign)."
                                    )
                                else:
                                    st.session_state["tune_warning"] = (
                                        f"Regression alert on Rule {idx} (`{rule.rule_slug}.yml`): "
                                        + " | ".join(reg["failures"])
                                    )
                            st.session_state["tune_notice"] = notice
                            st.rerun()

                with tune_col:
                    st.markdown("**AI false-positive tuning**")
                    st.caption(
                        f"Describe legitimate tools, parent processes, or paths to exclude. "
                        f"Vertex AI (`{active_model}`) adds clean Sigma filter blocks, validates via `sigma check`, "
                        "shows a before/after diff, and runs saved fixtures."
                    )
                    tune_input = st.text_area(
                        "Describe legitimate activity or paths to exclude",
                        key=f"tune_input_{idx}_{rule.rule_slug}",
                        height=140,
                        label_visibility="collapsed",
                        placeholder="e.g., Exclude ParentImage ending in services.exe or C:\\Program Files\\LegitApp\\",
                    )
                    if st.button(
                        "Apply tuning & re-validate",
                        key=f"tune_btn_{idx}_{rule.rule_slug}",
                        icon=":material/tune:",
                        disabled=not tune_input.strip(),
                    ):
                        prev_yaml = rule.sigma_rule_yaml
                        with st.spinner(f"Tuning {rule.rule_slug}.yml with {active_model}..."):
                            tuned_rule, tune_msg = sigma_engine.tune_single_rule(
                                rule, tune_input, model_name=active_model
                            )
                            if tuned_rule:
                                st.session_state["last_pkg"].rules[rule_pos] = tuned_rule
                                st.session_state[f"_pending_yaml_{idx}_{tuned_rule.rule_slug}"] = (
                                    tuned_rule.sigma_rule_yaml
                                )
                                new_diff_key = f"_pack_last_diff_{pkg.campaign_slug}_{idx}_{tuned_rule.rule_slug}"
                                if prev_yaml.strip() != tuned_rule.sigma_rule_yaml.strip():
                                    st.session_state[new_diff_key] = {
                                        "old": prev_yaml,
                                        "new": tuned_rule.sigma_rule_yaml,
                                        "reason": f"AI tuning ({active_model})",
                                    }
                                sigma_engine.save_package_to_disk(st.session_state["last_pkg"])
                                notice = f"Tuned, validated, and saved Rule {idx} (`{tuned_rule.rule_slug}.yml`)."

                                saved_fixture = dry_run.load_rule_fixture(pkg.campaign_slug, tuned_rule.rule_slug)
                                if saved_fixture is not None:
                                    reg = dry_run.run_rule_regression_tests(tuned_rule.sigma_rule_yaml, saved_fixture)
                                    if reg["passed"]:
                                        notice += (
                                            f" Regression suite passed ({reg['attack_passed']}/{reg['attack_total']} attack, "
                                            f"{reg['benign_passed']}/{reg['benign_total']} benign)."
                                        )
                                    else:
                                        st.session_state["tune_warning"] = (
                                            f"Regression alert on Rule {idx} (`{tuned_rule.rule_slug}.yml`): "
                                            + " | ".join(reg["failures"])
                                        )

                                st.session_state["tune_notice"] = notice
                                st.rerun()
                            else:
                                st.error(tune_msg, icon=":material/error:")

            with rule_tab_dryrun:
                render_dry_run_tester(pkg.campaign_slug, idx, rule, model_name=active_model)

    with pack_tab_batch:
        render_campaign_dry_run(pkg)
