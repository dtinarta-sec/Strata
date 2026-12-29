"""Strata — Minimalist Local Detection Engineering & Threat Hunting Workbench."""

from __future__ import annotations

import streamlit as st

import intel_enrichment
import rule_library
import sigma_engine
from ui.analysis_view import render_analysis_view
from ui.attack_map_view import render_attack_map_view
from ui.dialogs import show_intel_modal, show_quick_lookup_dialog
from ui.guide_view import render_how_it_works_guide
from ui.library_view import render_rule_library_view
from ui.pack_view import render_detection_pack_view
from ui.shared import (
    cached_compatible_pipelines,
    cached_siem_targets,
    rehydrate_package,
)

st.set_page_config(
    page_title="Strata",
    page_icon=":material/layers:",
    layout="wide",
)

# --- Session State Initialization ---
st.session_state.setdefault("cti_text", "")
st.session_state.setdefault("source_label", "Manual text input")
st.session_state.setdefault("last_uploaded", None)
st.session_state.setdefault("last_pkg", None)
st.session_state.setdefault("tune_notice", None)
st.session_state.setdefault("tune_warning", None)
st.session_state.setdefault("active_view", "Detection pack" if st.session_state["last_pkg"] else "New analysis")
st.session_state.setdefault("_prev_target_siem", "lucene")
st.session_state.setdefault("kev_results", None)
st.session_state.setdefault("kev_status", None)
st.session_state.setdefault("batch_enrichment", None)
st.session_state.setdefault("lib_notice", None)
st.session_state.setdefault("lib_warning", None)
st.session_state.setdefault("lib_bulk_test_res", None)
st.session_state.setdefault("vertex_model_ctrl", sigma_engine.DEFAULT_MODEL)

# Trigger VirusTotal-style modal cleanly if queued from a previous dialog/button
if "_open_intel_modal" in st.session_state:
    queued_ioc = st.session_state.pop("_open_intel_modal")
    show_intel_modal(queued_ioc)

# --- Sidebar: Navigation Shortcuts, SIEM Output, Vertex AI Model & Saved Packs ---
with st.sidebar:
    st.markdown("### Strata")
    st.caption("Local detection workbench")

    if st.button("New analysis", icon=":material/add:", width="stretch"):
        st.session_state["active_view"] = "New analysis"
        st.rerun()

    lib_count = len(rule_library.load_library())
    if st.button(f"Rule library ({lib_count})", icon=":material/bookmarks:", width="stretch"):
        st.session_state["active_view"] = "Rule library"
        st.rerun()

    if st.button("ATT&CK map", icon=":material/grid_view:", width="stretch"):
        st.session_state["active_view"] = "ATT&CK map"
        st.rerun()

    if st.button("IOC lookup (VT)", icon=":material/travel_explore:", width="stretch"):
        show_quick_lookup_dialog()

    st.space("small")
    st.markdown("**SIEM output**")
    siem_targets = cached_siem_targets()
    selected_target = st.segmented_control(
        "Target SIEM",
        options=siem_targets,
        default=siem_targets[0],
        key="target_siem_ctrl",
        help="Installed pySigma target syntax. Re-compiles rules locally with zero AI cost.",
    )
    target_siem = selected_target or siem_targets[0]

    compatible_pipelines = cached_compatible_pipelines(target_siem)
    default_pipeline = sigma_engine.default_pipeline_for_target(target_siem, compatible_pipelines)

    if (
        st.session_state["_prev_target_siem"] != target_siem
        or st.session_state.get("pipeline_ctrl") not in compatible_pipelines
    ):
        st.session_state["_prev_target_siem"] = target_siem
        st.session_state["pipeline_ctrl"] = default_pipeline

    pipeline = st.selectbox(
        "Field mapping pipeline",
        options=compatible_pipelines,
        key="pipeline_ctrl",
        help="Filtered authoritatively to pipelines compatible with the selected SIEM target.",
    )

    st.space("small")
    st.markdown("**Vertex AI model**")
    current_model_choice = st.session_state.get("vertex_model_ctrl") or sigma_engine.DEFAULT_MODEL
    model_options = list(dict.fromkeys(sigma_engine.RECOMMENDED_MODELS + [str(current_model_choice)]))
    chosen_model = st.selectbox(
        "Active Vertex AI model",
        options=model_options,
        key="vertex_model_ctrl",
        accept_new_options=True,
        label_visibility="collapsed",
        help=(
            "Choose a Gemini model or type any custom Vertex AI model ID and press Enter. "
            "Use Flash for fast/cheap daily runs or Pro (e.g. gemini-3.1-pro-preview) for dense APT reports."
        ),
    )
    active_model = (str(chosen_model).strip() if chosen_model else "") or sigma_engine.DEFAULT_MODEL

    st.space("small")
    st.markdown("**Saved packs**")
    saved_packs = sigma_engine.list_saved_packages()
    if saved_packs:
        labels = [f"{p.campaign_slug} ({len(p.rules)} rules)" for _, p in saved_packs]
        selected_idx = st.selectbox(
            "Saved detection packs",
            range(len(saved_packs)),
            format_func=lambda i: labels[i],
            label_visibility="collapsed",
        )
        hist_col1, hist_col2 = st.columns(2)
        with hist_col1:
            if st.button("Open", icon=":material/folder_open:", width="stretch"):
                st.session_state["last_pkg"] = saved_packs[selected_idx][1]
                st.session_state["active_view"] = "Detection pack"
                st.rerun()
        with hist_col2:
            if st.button("Delete", icon=":material/delete:", width="stretch"):
                folder_to_delete, deleted_pkg = saved_packs[selected_idx]
                sigma_engine.delete_saved_package(folder_to_delete)
                if (
                    st.session_state["last_pkg"]
                    and st.session_state["last_pkg"].campaign_slug == deleted_pkg.campaign_slug
                ):
                    st.session_state["last_pkg"] = None
                    st.session_state["active_view"] = "New analysis"
                st.rerun()

        combined_layer_json = sigma_engine.build_combined_navigator_layer([p for _, p in saved_packs])
        st.download_button(
            label=f"Combined ATT&CK ({len(saved_packs)})",
            data=combined_layer_json,
            file_name="strata_combined_navigator_layer.json",
            mime="application/json",
            icon=":material/map:",
            width="stretch",
            help="Export one ATT&CK Navigator v4.5 heatmap covering all saved packs.",
        )
    else:
        st.caption("No saved packs yet.")

    st.space("small")
    intel_flags = ["KEV", "SigmaHQ"]
    if intel_enrichment.get_vt_api_key():
        intel_flags.append("VT")
    if intel_enrichment.get_abusech_api_key():
        intel_flags.append("Abuse.ch")
    st.caption(f"Project: `{sigma_engine.PROJECT_ID or 'unset'}` · `{sigma_engine.LOCATION}`")
    st.caption(f"Intel: `{' · '.join(intel_flags)}`")

# --- Compact Main Header ---
pkg = rehydrate_package(st.session_state.get("last_pkg"))
if pkg is not None and pkg is not st.session_state.get("last_pkg"):
    st.session_state["last_pkg"] = pkg

view_options = (
    ["New analysis", "Detection pack", "Rule library", "ATT&CK map", "How it works"]
    if pkg is not None
    else ["New analysis", "Rule library", "ATT&CK map", "How it works"]
)

if "_pending_view" in st.session_state:
    st.session_state["active_view"] = st.session_state.pop("_pending_view")

if st.session_state.get("active_view") not in view_options:
    st.session_state["active_view"] = "Detection pack" if pkg is not None else "New analysis"

hdr_left, hdr_right = st.columns([4, 1], vertical_alignment="center")
with hdr_left:
    st.title("Strata", anchor=False)
    st.caption("Turn threat reports into validated Sigma rules, SIEM queries, and local dry-run tests.")
with hdr_right:
    if st.session_state["active_view"] == "How it works":
        if st.button("Back to workspace", icon=":material/arrow_back:", width="stretch"):
            st.session_state["active_view"] = "Detection pack" if pkg is not None else "New analysis"
            st.rerun()
    else:
        if st.button("Guide", icon=":material/menu_book:", width="stretch"):
            st.session_state["active_view"] = "How it works"
            st.rerun()

chosen_view = st.segmented_control(
    "Workspace view",
    options=view_options,
    key="active_view",
    label_visibility="collapsed",
)
active_view = chosen_view or view_options[0]

# --- Route to Modular Workspace Views ---
if active_view == "New analysis":
    render_analysis_view(active_model)
elif active_view == "Detection pack" and pkg is not None:
    render_detection_pack_view(pkg, target_siem, pipeline, active_model)
elif active_view == "Rule library":
    render_rule_library_view(target_siem, pipeline, active_model)
elif active_view == "ATT&CK map":
    render_attack_map_view(target_siem, pipeline)
elif active_view == "How it works":
    render_how_it_works_guide()
