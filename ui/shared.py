"""Shared Streamlit caching, formatting helpers, package rehydration, and YAML diff display."""

from __future__ import annotations

from pathlib import Path

import streamlit as st

import intel_enrichment
import rule_library
import sigma_engine

GUIDE_PDF_PATH = Path("Strata_Workflow_and_Guide.pdf")

_STATUS_DOTS: dict[str, str] = {
    "Draft": "🟠",
    "Tested": "🔵",
    "Production": "🟢",
    "Archived": "⚪",
}


@st.cache_data(max_entries=4)
def cached_siem_targets() -> list[str]:
    """Cache installed sigma-cli SIEM targets."""
    return sigma_engine.list_installed_siem_targets()


@st.cache_data(max_entries=16)
def cached_compatible_pipelines(target_siem: str, _schema_ver: int = 2) -> list[str]:
    """Cache sigma-cli pipelines authoritatively compatible with the selected SIEM target."""
    return sigma_engine.list_compatible_pipelines(target_siem)


@st.cache_data(max_entries=256)
def cached_convert_sigma_yaml(yaml_text: str, target: str, pipeline: str) -> str:
    """Cache deterministic local `sigma convert` output across Streamlit reruns."""
    return sigma_engine.convert_sigma_yaml(yaml_text, target, pipeline)


@st.cache_data(max_entries=256)
def cached_rule_quality(yaml_text: str) -> dict:
    """Cache local Sigma schema and SigmaHQ hygiene scoring."""
    return sigma_engine.analyze_rule_quality(yaml_text)


@st.cache_data(max_entries=32)
def cached_build_zip_bundle(pkg_json: str, target_siem: str, pipeline: str) -> bytes:
    """Cache ZIP bundle compilation for the active package and SIEM settings."""
    pkg_obj = sigma_engine.DetectionPackage.model_validate_json(pkg_json)
    return sigma_engine.build_zip_bundle(
        pkg_obj,
        target_siem,
        pipeline,
        query_compiler=cached_convert_sigma_yaml,
    )


def quality_badge_color(grade: str) -> str:
    if grade in {"A", "B"}:
        return "green"
    if grade == "C":
        return "orange"
    return "red"


def vt_verdict_color(verdict: str) -> str:
    v = (verdict or "").lower()
    if v == "malicious":
        return "red"
    if v == "suspicious":
        return "orange"
    return "green"


def status_badge_color(status: str) -> str:
    s = (status or "").lower()
    if s == "production":
        return "green"
    if s == "tested":
        return "blue"
    if s == "draft":
        return "orange"
    return "gray"


def format_status_label(status: str) -> str:
    """Color-coded lifecycle status label for selectboxes, filters, and inline table dropdowns."""
    dot = _STATUS_DOTS.get(status, "⚪")
    return f"{dot} {status}"


def library_rule_to_item(rule: rule_library.LibraryRule) -> sigma_engine.SigmaRuleItem:
    """Adapt a LibraryRule into a SigmaRuleItem for shared tuning, dry-run, and overlap helpers."""
    return sigma_engine.SigmaRuleItem(
        rule_slug=rule.rule_slug,
        kill_chain_phase=rule.kill_chain_phase,
        mitre_technique=rule.mitre_technique,
        hunt_hypothesis=rule.hunt_hypothesis or f"Detects {rule.title}.",
        required_telemetry=rule.required_telemetry or ["Standard Sigma logsource telemetry"],
        false_positives=rule.false_positives or ["Review legitimate administrative activity"],
        sigma_rule_yaml=rule.sigma_rule_yaml,
    )


def rehydrate_package(raw_pkg: object) -> sigma_engine.DetectionPackage | None:
    """Upgrade any stale hot-reloaded DetectionPackage instance in session state to the current schema."""
    if raw_pkg is None:
        return None
    if (
        isinstance(raw_pkg, sigma_engine.DetectionPackage)
        and hasattr(raw_pkg, "enriched_cves")
        and hasattr(raw_pkg, "enriched_iocs")
        and hasattr(raw_pkg, "model_used")
        and hasattr(raw_pkg, "sources")
        and hasattr(raw_pkg, "project_name")
        and hasattr(raw_pkg, "include_intel_in_prompt")
    ):
        return raw_pkg
    try:
        data = raw_pkg.model_dump() if hasattr(raw_pkg, "model_dump") else dict(raw_pkg)  # type: ignore[arg-type]
        return sigma_engine.DetectionPackage.model_validate(data)
    except Exception:
        return None


def render_yaml_diff_panel(
    old_yaml: str,
    new_yaml: str,
    *,
    title: str = "Last YAML change (before vs. after)",
    from_label: str = "before.yml",
    to_label: str = "after.yml",
    expanded: bool = True,
) -> None:
    """Render a clean unified diff code block whenever two Sigma YAML strings differ."""
    diff_text = sigma_engine.compute_yaml_diff(
        old_yaml,
        new_yaml,
        from_label=from_label,
        to_label=to_label,
    )
    if not diff_text:
        return
    added = sum(1 for ln in diff_text.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_text.splitlines() if ln.startswith("-") and not ln.startswith("---"))
    with st.expander(f"{title} (+{added} / -{removed} lines)", expanded=expanded):
        st.code(diff_text, language="diff", wrap_lines=True)


def render_siem_query_panel(
    yaml_text: str,
    primary_siem: str,
    primary_pipeline: str,
    *,
    key_prefix: str,
) -> None:
    """Render the primary compiled SIEM query plus an optional side-by-side Multi-SIEM comparison grid."""
    st.markdown(f"**Compiled SIEM query (`{primary_siem}` · `{primary_pipeline}`)**")
    compiled_q = cached_convert_sigma_yaml(yaml_text, primary_siem, primary_pipeline)
    st.code(compiled_q, language="text", wrap_lines=True)

    all_targets = cached_siem_targets()
    other_targets = [t for t in all_targets if t != primary_siem]
    if not other_targets:
        return

    with st.expander("Compare across multiple SIEMs (side-by-side · zero AI cost)", expanded=False):
        default_compare = [t for t in ("splunk", "lucene", "esql") if t in other_targets][:2]
        compare_targets = st.multiselect(
            "Additional SIEM targets to compare",
            options=other_targets,
            default=default_compare,
            max_selections=3,
            key=f"multi_siem_{key_prefix}",
            help="Each target compiles locally using its authoritative default compatible pipeline.",
        )
        if not compare_targets:
            st.caption("Select one or more SIEM targets above to compare compiled queries side-by-side.")
            return

        cols = st.columns(len(compare_targets), gap="small")
        for col, target in zip(cols, compare_targets):
            compat = cached_compatible_pipelines(target)
            def_pipe = sigma_engine.default_pipeline_for_target(target, compat)
            q_text = cached_convert_sigma_yaml(yaml_text, target, def_pipe)
            with col:
                st.caption(f"`{target}` · `{def_pipe}`")
                st.code(q_text, language="text", wrap_lines=True)


def render_ioc_hunt_query_panel(
    iocs: dict[str, list[str]],
    *,
    key_prefix: str,
    default_format: str = "lucene",
) -> None:
    """Render deterministic zero-AI-cost SIEM IOC hunting queries for extracted or saved IOCs."""
    total_iocs = sum(len(iocs.get(k) or []) for k in ("sha256", "sha1", "md5", "ipv4", "domains", "urls"))
    if total_iocs == 0:
        return

    with st.expander(f"IOC hunting queries ({total_iocs} indicator(s) · zero AI cost)", expanded=False):
        fmt_default = default_format if default_format in intel_enrichment.IOC_HUNT_FORMATS else "lucene"
        q_c1, q_c2 = st.columns([2.2, 1.4], vertical_alignment="bottom")
        with q_c1:
            chosen_fmt = st.segmented_control(
                "SIEM hunt query format",
                options=intel_enrichment.IOC_HUNT_FORMATS,
                default=fmt_default,
                key=f"ioc_hunt_fmt_{key_prefix}",
            )
            active_fmt = chosen_fmt or fmt_default

        queries = intel_enrichment.generate_ioc_hunt_queries(iocs, siem_format=active_fmt)
        if not queries:
            st.caption("No huntable IOCs available.")
            return

        export_txt = "\n\n".join(f"=== {cat} ({active_fmt.upper()}) ===\n{q}" for cat, q in queries.items())
        with q_c2:
            st.download_button(
                label=f"Download {active_fmt.upper()} queries (.txt)",
                data=export_txt,
                file_name=f"strata_ioc_hunt_{active_fmt}.txt",
                mime="text/plain",
                icon=":material/download:",
                width="stretch",
                key=f"ioc_hunt_dl_{key_prefix}_{active_fmt}",
            )

        tab_names = list(queries.keys())
        tabs = st.tabs(tab_names)
        for tab, cat in zip(tabs, tab_names):
            with tab:
                st.code(queries[cat], language="text", wrap_lines=True)
