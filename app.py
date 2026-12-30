"""Strata — Minimalist Local Detection Engineering & Threat Hunting Workbench."""

from __future__ import annotations

import streamlit as st

import intel_enrichment
import rule_library
import sigma_engine
from ui.attack_map_view import render_attack_map_view
from ui.dialogs import show_create_project_dialog, show_intel_modal, show_quick_lookup_dialog
from ui.guide_view import render_how_it_works_guide
from ui.library_view import render_rule_library_view
from ui.projects_view import render_project_workspace, render_projects_home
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

TOP_VIEWS = ["Projects", "Rule library", "ATT&CK map", "How it works"]

# --- Session State Initialization ---
st.session_state.setdefault("last_pkg", None)
st.session_state.setdefault("tune_notice", None)
st.session_state.setdefault("tune_warning", None)
st.session_state.setdefault("active_view", "Projects")
st.session_state.setdefault("_prev_target_siem", "lucene")
st.session_state.setdefault("lib_notice", None)
st.session_state.setdefault("lib_warning", None)
st.session_state.setdefault("lib_bulk_test_res", None)
st.session_state.setdefault("vertex_model_ctrl", sigma_engine.DEFAULT_MODEL)

# Handle queued navigation & legacy view names cleanly
if "_pending_view" in st.session_state:
    st.session_state["active_view"] = st.session_state.pop("_pending_view")
if st.session_state.get("active_view") in {"New analysis", "Detection pack"}:
    st.session_state["active_view"] = "Projects"
if st.session_state.get("active_view") not in TOP_VIEWS:
    st.session_state["active_view"] = "Projects"

# Trigger VirusTotal-style modal cleanly if queued from a previous dialog/button
if "_open_intel_modal" in st.session_state:
    queued_ioc = st.session_state.pop("_open_intel_modal")
    show_intel_modal(queued_ioc)

# Rehydrate any stale hot-reloaded DetectionPackage in session state
pkg = rehydrate_package(st.session_state.get("last_pkg"))
if pkg is not None and pkg is not st.session_state.get("last_pkg"):
    st.session_state["last_pkg"] = pkg

active_view = st.session_state["active_view"]

# --- Minimalist Calm Sidebar ---
with st.sidebar:
    st.markdown("### Strata")
    st.caption("Detection engineering workbench")

    proj_count = len(sigma_engine.list_saved_packages())
    lib_count = len(rule_library.load_library())

    if st.button(
        f"Projects ({proj_count})",
        icon=":material/folder_copy:",
        type="primary" if active_view == "Projects" else "secondary",
        width="stretch",
        key="nav_projects_btn",
    ):
        st.session_state["active_view"] = "Projects"
        st.rerun()

    if st.button(
        f"Rule library ({lib_count})",
        icon=":material/bookmarks:",
        type="primary" if active_view == "Rule library" else "secondary",
        width="stretch",
        key="nav_library_btn",
    ):
        st.session_state["active_view"] = "Rule library"
        st.session_state["lib_open_rule_id"] = None
        st.rerun()

    if st.button(
        "ATT&CK map",
        icon=":material/grid_view:",
        type="primary" if active_view == "ATT&CK map" else "secondary",
        width="stretch",
        key="nav_attack_btn",
    ):
        st.session_state["active_view"] = "ATT&CK map"
        st.rerun()

    if st.button(
        "How it works",
        icon=":material/menu_book:",
        type="primary" if active_view == "How it works" else "secondary",
        width="stretch",
        key="nav_guide_btn",
    ):
        st.session_state["active_view"] = "How it works"
        st.rerun()

    st.divider()
    st.markdown("**Workspace settings**")

    siem_targets = cached_siem_targets()
    if st.session_state.get("target_siem_ctrl") not in siem_targets:
        st.session_state["target_siem_ctrl"] = siem_targets[0]
    target_siem = st.selectbox(
        "Target SIEM",
        options=siem_targets,
        key="target_siem_ctrl",
        help="Installed pySigma backend target. Re-compiles queries locally at zero AI cost.",
    )

    compatible_pipelines = cached_compatible_pipelines(target_siem)
    default_pipeline = sigma_engine.default_pipeline_for_target(target_siem, compatible_pipelines)
    if (
        st.session_state["_prev_target_siem"] != target_siem
        or st.session_state.get("pipeline_ctrl") not in compatible_pipelines
    ):
        st.session_state["_prev_target_siem"] = target_siem
        st.session_state["pipeline_ctrl"] = default_pipeline

    pipeline = st.selectbox(
        "Field pipeline",
        options=compatible_pipelines,
        key="pipeline_ctrl",
        help="Authoritatively filtered to pipelines compatible with the selected SIEM target.",
    )

    current_model_choice = st.session_state.get("vertex_model_ctrl") or sigma_engine.DEFAULT_MODEL
    model_options = list(dict.fromkeys(sigma_engine.RECOMMENDED_MODELS + [str(current_model_choice)]))
    chosen_model = st.selectbox(
        "Vertex AI model",
        options=model_options,
        key="vertex_model_ctrl",
        accept_new_options=True,
        help=(
            "Choose a Gemini model or type any custom Vertex AI model ID and press Enter. "
            "Use Flash for fast/cheap runs or Pro (e.g. gemini-3.1-pro-preview) for dense APT reports."
        ),
    )
    active_model = (str(chosen_model).strip() if chosen_model else "") or sigma_engine.DEFAULT_MODEL

    st.space("small")
    if st.button("Quick IOC lookup (VT)", icon=":material/travel_explore:", width="stretch", key="sidebar_vt_btn"):
        show_quick_lookup_dialog()

    st.space("small")
    intel_flags = ["KEV", "SigmaHQ", "Atomic"]
    if intel_enrichment.get_vt_api_key():
        intel_flags.append("VT")
    if intel_enrichment.get_abusech_api_key():
        intel_flags.append("Abuse.ch")
    st.caption(f"GCP: `{sigma_engine.PROJECT_ID or 'unset'}` · `{sigma_engine.LOCATION}`")
    st.caption(f"Intel: `{' · '.join(intel_flags)}`")

# --- Compact Page Header ---
hdr_l, hdr_r = st.columns([4, 1.2], vertical_alignment="center")
with hdr_l:
    st.title("Strata", anchor=False)
    st.caption("Local-first detection engineering workbench — multi-source CTI to validated Sigma, SIEM queries, and ATT&CK coverage.")
with hdr_r:
    if active_view == "Projects" and pkg is None:
        if st.button("Guide", icon=":material/menu_book:", width="stretch", key="hdr_guide_btn"):
            st.session_state["active_view"] = "How it works"
            st.rerun()
    elif active_view == "How it works":
        if st.button("Back to Projects", icon=":material/arrow_back:", width="stretch", key="hdr_back_btn"):
            st.session_state["active_view"] = "Projects"
            st.rerun()
    else:
        if st.button("New project", icon=":material/add:", width="stretch", key="hdr_new_proj_btn"):
            show_create_project_dialog()

# --- Route to Active View ---
if active_view == "Projects":
    if pkg is None:
        render_projects_home()
    else:
        render_project_workspace(pkg, target_siem, pipeline, active_model)
elif active_view == "Rule library":
    render_rule_library_view(target_siem, pipeline, active_model)
elif active_view == "ATT&CK map":
    render_attack_map_view(target_siem, pipeline)
elif active_view == "How it works":
    render_how_it_works_guide()
