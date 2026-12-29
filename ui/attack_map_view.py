"""Built-in interactive MITRE ATT&CK Coverage Heatmap & Gap Analysis page (Apache ECharts)."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

import rule_library
import sigma_engine
from ui.shared import (
    cached_rule_quality,
    format_status_label,
    quality_badge_color,
    render_siem_query_panel,
    status_badge_color,
)

SCOPE_OPTIONS = [
    "Combined (Packs + Library)",
    "Rule library (All)",
    "Rule library (Production only)",
    "Rule library (Tested + Production)",
    "All saved packs",
]


def _collect_scope_entries(scope: str) -> list[dict[str, Any]]:
    """Gather normalized rule metadata dicts across Rule library and/or saved Detection packs."""
    entries: list[dict[str, Any]] = []

    include_lib = scope != "All saved packs"
    include_packs = scope in {"Combined (Packs + Library)", "All saved packs"}

    if include_lib:
        lib_rules = rule_library.load_library()
        for r in lib_rules:
            if scope == "Rule library (Production only)" and r.status != "Production":
                continue
            if scope == "Rule library (Tested + Production)" and r.status not in {"Tested", "Production"}:
                continue
            entries.append(
                {
                    "rule_uid": f"lib:{r.library_id}",
                    "title": r.title,
                    "rule_slug": r.rule_slug,
                    "mitre_technique": r.mitre_technique,
                    "kill_chain_phase": r.kill_chain_phase,
                    "sigma_rule_yaml": r.sigma_rule_yaml,
                    "source": f"Library ({r.source_campaign})",
                    "status": r.status,
                    "level": r.level,
                    "hunt_hypothesis": r.hunt_hypothesis,
                }
            )

    if include_packs:
        saved_packs = sigma_engine.list_saved_packages()
        for _, pkg in saved_packs:
            for idx, r in enumerate(pkg.rules, start=1):
                entries.append(
                    {
                        "rule_uid": f"pack:{pkg.campaign_slug}:{idx}:{r.rule_slug}",
                        "title": f"{pkg.campaign_slug} · {r.rule_slug}",
                        "rule_slug": r.rule_slug,
                        "mitre_technique": r.mitre_technique,
                        "kill_chain_phase": r.kill_chain_phase,
                        "sigma_rule_yaml": r.sigma_rule_yaml,
                        "source": f"Pack: {pkg.campaign_slug}",
                        "status": "Pack",
                        "level": "medium",
                        "hunt_hypothesis": r.hunt_hypothesis,
                    }
                )

    return entries


def render_attack_map_view(target_siem: str, pipeline: str) -> None:
    """Render the built-in interactive MITRE ATT&CK Coverage Heatmap & Gap Analysis workspace."""
    with st.container(border=True):
        hdr_l, hdr_r = st.columns([2.4, 2.0], vertical_alignment="center")
        with hdr_l:
            st.subheader("MITRE ATT&CK coverage map", anchor=False)
            st.caption(
                f"Interactive kill-chain heatmap and blind-spot analysis · ATT&CK v{sigma_engine.ATTACK_VERSION} (100% local)"
            )
        with hdr_r:
            scope = st.selectbox(
                "Coverage scope",
                options=SCOPE_OPTIONS,
                index=0,
                key="attack_map_scope",
                label_visibility="collapsed",
            )

    entries = _collect_scope_entries(scope)
    coverage = sigma_engine.build_attack_coverage_data(entries)

    # Export matching Navigator layer directly from the active scope
    nav_json = sigma_engine.build_navigator_layer_from_entries(
        entries,
        layer_name=f"Strata ATT&CK Coverage — {scope}",
        description=f"Mapped {coverage['covered_techniques_count']} techniques across {coverage['covered_tactics']}/{coverage['total_tactics']} tactics.",
    )

    # --- Top KPI Metrics Strip ---
    k1, k2, k3, k4 = st.columns(4)
    k1.metric(
        "Covered tactics",
        f"{coverage['covered_tactics']} / {coverage['total_tactics']}",
        border=True,
    )
    k2.metric(
        "Covered techniques",
        coverage["covered_techniques_count"],
        border=True,
    )
    k3.metric(
        "Mapped rules",
        f"{coverage['mapped_rules_count']} / {coverage['total_rules_count']}",
        border=True,
    )
    k4.metric(
        "Blind-spot tactics",
        len(coverage["blind_spot_tactics"]),
        border=True,
    )

    if not entries:
        with st.container(border=True):
            st.markdown(f"**No rules found for `{scope}`**")
            st.caption(
                "Generate a detection pack under **New analysis**, promote rules to your **Rule library**, "
                "or switch the scope selector above."
            )
        return

    with st.container(horizontal=True, horizontal_alignment="right"):
        st.download_button(
            label="Export ATT&CK Navigator (.json)",
            data=nav_json,
            file_name=f"strata_attack_coverage_{sigma_engine.sanitize_slug(scope)}.json",
            mime="application/json",
            icon=":material/map:",
            type="primary",
            key="attack_map_dl_nav_btn",
        )

    # --- Chart 1: Kill-Chain Tactic Coverage Bar Chart (ECharts) ---
    with st.container(border=True):
        st.markdown("**Kill-chain coverage by tactic**")
        st.caption("All MITRE ATT&CK Enterprise tactics in kill-chain order. Zero-height bars highlight coverage gaps.")
        tactic_df = pd.DataFrame(coverage["tactic_summary"])[["Tactic", "Techniques", "Rules"]]
        st.echarts_chart(
            {
                "legend": {"top": 0},
                "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                "grid": {"left": 44, "right": 18, "top": 36, "bottom": 88},
                "dataset": {"source": tactic_df},
                "xAxis": {
                    "type": "category",
                    "axisLabel": {"rotate": 32, "interval": 0, "fontSize": 11},
                },
                "yAxis": {"type": "value", "minInterval": 1},
                "series": [
                    {"type": "bar", "name": "Techniques", "encode": {"x": "Tactic", "y": "Techniques"}},
                    {"type": "bar", "name": "Rules", "encode": {"x": "Tactic", "y": "Rules"}},
                ],
            },
            height=330,
            key=f"attack_tactic_bar_{sigma_engine.sanitize_slug(scope)}",
            alt="MITRE ATT&CK covered techniques and mapped rules across all Enterprise kill-chain tactics",
        )

        if coverage["blind_spot_tactics"]:
            st.caption("Uncovered (blind-spot) tactics:")
            with st.container(horizontal=True):
                for tac_name in coverage["blind_spot_tactics"]:
                    st.badge(tac_name, color="gray")

    # --- Chart 2: Interactive Tactic × Technique Coverage Heatmap (ECharts) ---
    cells = coverage["heatmap_cells"]
    if not cells:
        st.info("None of the rules in this scope contain valid MITRE ATT&CK technique tags.", icon=":material/info:")
        return

    with st.container(border=True):
        st.markdown("**Tactic × Technique coverage heatmap**")
        st.caption(
            "Cell intensity reflects the number of mapped rules. Click any cell (or use the selector below) to inspect its rules."
        )
        cells_df = pd.DataFrame(cells)
        tactic_axis = [row["Tactic"] for row in coverage["tactic_summary"] if row["Techniques"] > 0]
        tech_axis = list(dict.fromkeys(cells_df["Technique"].tolist()))
        max_rules = max(int(cells_df["Rules"].max()), 2)
        chart_height = max(280, min(680, 120 + 28 * len(tech_axis)))

        heat_event = st.echarts_chart(
            {
                "tooltip": {
                    "position": "top",
                    "formatter": "{@Technique}<br/>Tactic: {@Tactic}<br/>Rules: {@Rules} ({@Statuses})",
                },
                "grid": {"left": 240, "right": 36, "top": 20, "bottom": 76},
                "dataset": {"source": cells_df},
                "xAxis": {
                    "type": "category",
                    "data": tactic_axis,
                    "splitArea": {"show": True},
                    "axisLabel": {"rotate": 25, "interval": 0, "fontSize": 11},
                },
                "yAxis": {
                    "type": "category",
                    "data": tech_axis,
                    "splitArea": {"show": True},
                    "axisLabel": {"fontSize": 11},
                },
                "visualMap": {
                    "min": 1,
                    "max": max_rules,
                    "calculable": False,
                    "orient": "horizontal",
                    "left": "center",
                    "bottom": 0,
                    "inRange": {"color": ["#1e3a5f", "#2563eb", "#60a5fa"]},
                },
                "series": [
                    {
                        "name": "Mapped Rules",
                        "type": "heatmap",
                        "selectedMode": "single",
                        "encode": {
                            "x": "Tactic",
                            "y": "Technique",
                            "value": "Rules",
                            "tooltip": ["Technique", "Tactic", "Rules", "Statuses", "Sources"],
                        },
                        "label": {"show": True, "formatter": "{@Rules}"},
                        "emphasis": {
                            "itemStyle": {"shadowBlur": 8, "shadowColor": "rgba(37, 99, 235, 0.55)"}
                        },
                    }
                ],
            },
            height=chart_height,
            on_select="rerun",
            key=f"attack_heatmap_{sigma_engine.sanitize_slug(scope)}",
            alt="Interactive MITRE ATT&CK heatmap mapping covered techniques across tactics colored by rule count",
        )

    # Check if user clicked a cell on the heatmap to auto-select that technique
    clicked_tech_id: str | None = None
    try:
        selected_groups = heat_event.selection.selected if heat_event and heat_event.selection else []
        if selected_groups:
            indices = selected_groups[0].get("data_indices") or []
            if indices and 0 <= indices[0] < len(cells_df):
                clicked_tech_id = str(cells_df.iloc[indices[0]]["Technique ID"])
    except Exception:
        clicked_tech_id = None

    # --- Covered Techniques Table & Drilldown ---
    covered_list = coverage["covered_techniques"]
    summary_rows = [
        {
            "Technique ID": item["Technique ID"],
            "Name": item["Name"],
            "Tactics": item["Tactics"],
            "Rules": item["Rules"],
            "Statuses": item["Statuses"],
            "Sources": item["Sources"],
        }
        for item in covered_list
    ]
    st.dataframe(
        summary_rows,
        width="stretch",
        hide_index=True,
        alt="Covered MITRE ATT&CK techniques showing technique ID, name, tactics, mapped rule count, statuses, and sources",
    )

    tech_ids = [item["Technique ID"] for item in covered_list]
    tech_labels = {item["Technique ID"]: f"{item['Technique ID']} · {item['Name']} ({item['Rules']} rule(s))" for item in covered_list}
    pick_key = "attack_map_selected_tech"
    if clicked_tech_id and clicked_tech_id in tech_ids:
        st.session_state[pick_key] = clicked_tech_id
    elif st.session_state.get(pick_key) not in tech_ids:
        st.session_state[pick_key] = tech_ids[0]

    chosen_tid = st.selectbox(
        "Inspect mapped rules for technique",
        options=tech_ids,
        format_func=lambda tid: tech_labels[tid],
        key=pick_key,
    )
    chosen_item = next(item for item in covered_list if item["Technique ID"] == chosen_tid)

    with st.container(border=True):
        st.markdown(f"#### {chosen_item['Technique ID']} — {chosen_item['Name']}")
        st.caption(f"Tactics: {chosen_item['Tactics']} · {chosen_item['Rules']} mapped rule(s)")

        for r_idx, rule_rec in enumerate(chosen_item["matched_rules"]):
            q = cached_rule_quality(rule_rec["sigma_rule_yaml"])
            with st.expander(
                f"{rule_rec['title']} · {rule_rec['source']} · Quality {q['score']}/100 ({q['grade']})",
                expanded=(len(chosen_item["matched_rules"]) == 1),
            ):
                with st.container(horizontal=True):
                    st.badge(
                        format_status_label(rule_rec["status"]) if rule_rec["status"] in rule_library.RULE_STATUSES else rule_rec["status"],
                        color=status_badge_color(rule_rec["status"]),
                    )
                    st.badge(f"Quality {q['score']}/100 ({q['grade']})", color=quality_badge_color(q["grade"]))
                    st.badge(rule_rec["source"], color="gray")
                if rule_rec.get("hunt_hypothesis"):
                    st.write(rule_rec["hunt_hypothesis"])
                render_siem_query_panel(
                    rule_rec["sigma_rule_yaml"],
                    target_siem,
                    pipeline,
                    key_prefix=f"att_{chosen_tid}_{r_idx}",
                )
