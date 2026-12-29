"""Fragment-isolated dry-run log testers (JSON/ECS/XML + Windows .evtx), campaign batch evaluator, and SigmaHQ overlap."""

from __future__ import annotations

import json
from typing import Any

import streamlit as st

import dry_run
import intel_enrichment
import rule_library
import sigma_engine
from ui.shared import library_rule_to_item


def _render_eval_results(results: list[dict[str, Any]], source_note: str = "") -> None:
    """Render dry-run results cleanly for both small manual batches and large `.evtx` files."""
    total = len(results)
    alerts = [r for r in results if r["matched"]]
    clean_count = total - len(alerts)

    if source_note:
        st.caption(source_note)

    if total <= 10:
        for item in results:
            ev_num = item["event_index"]
            blocks_str = " · ".join(
                f"`{b_name}`: {'MATCH' if b_hit else 'no match'}"
                for b_name, b_hit in item["blocks"].items()
            )
            if item["matched"]:
                st.error(
                    f"**Event #{ev_num} — Alert triggered** ({blocks_str})",
                    icon=":material/notifications_active:",
                )
            else:
                st.success(
                    f"**Event #{ev_num} — No alert** ({blocks_str})",
                    icon=":material/check_circle:",
                )
        return

    # Compact summary view for large batches / .evtx files
    m1, m2, m3 = st.columns(3)
    m1.metric("Events scanned", total, border=True)
    m2.metric("Alerts triggered", len(alerts), border=True)
    m3.metric("Clean / benign", clean_count, border=True)

    if not alerts:
        st.success(f"Evaluated {total} events — zero alerts triggered.", icon=":material/check_circle:")
        return

    alert_rows = []
    for item in alerts[:100]:
        ev = item["event"]
        alert_rows.append(
            {
                "Event #": item["event_index"],
                "EventID": str(ev.get("EventID", "—")),
                "Image / Process": str(ev.get("Image") or ev.get("TargetFilename") or ev.get("QueryName") or "—")[:90],
                "CommandLine / Details": str(ev.get("CommandLine") or ev.get("Details") or ev.get("DestinationIp") or "—")[:120],
                "Matched blocks": ", ".join(b for b, hit in item["blocks"].items() if hit) or "—",
            }
        )
    st.dataframe(
        alert_rows,
        width="stretch",
        hide_index=True,
        alt="Matching alert events detected during local pySigma dry-run evaluation",
    )
    if len(alerts) > 100:
        st.caption(f"Showing first 100 of {len(alerts)} triggered alert events.")


def _render_single_rule_evtx_tab(
    *,
    yaml_text: str,
    key_prefix: str,
    normalize_ecs: bool,
    on_save_fixture: Any,
) -> None:
    """Reusable Windows `.evtx` binary upload & dry-run panel for pack and library single-rule testers."""
    st.caption(
        "Upload a Windows Event Log (`.evtx`) directly from a lab host or Security-Datasets. "
        "Parsed 100% locally (`wevtutil` / `python-evtx`) — zero telemetry leaves your machine."
    )
    up_evtx = st.file_uploader(
        "Upload Windows Event Log (.evtx)",
        type=["evtx"],
        label_visibility="collapsed",
        key=f"{key_prefix}_evtx_upload",
    )
    ec1, ec2, ec3 = st.columns([1.2, 1.8, 1.3], vertical_alignment="bottom")
    with ec1:
        max_ev = st.number_input(
            "Max events",
            min_value=10,
            max_value=5000,
            value=250,
            step=50,
            key=f"{key_prefix}_evtx_max",
        )
    with ec2:
        eid_raw = st.text_input(
            "Filter Event IDs (optional)",
            placeholder="e.g. 1, 3, 11, 4688",
            key=f"{key_prefix}_evtx_eids",
        )
    with ec3:
        run_evtx = st.button(
            "Scan .evtx file",
            icon=":material/play_arrow:",
            type="primary",
            width="stretch",
            disabled=up_evtx is None,
            key=f"{key_prefix}_evtx_run_btn",
        )

    evtx_res_key = f"{key_prefix}_evtx_res"
    evtx_fix_key = f"{key_prefix}_evtx_fixmsg"

    if run_evtx and up_evtx is not None:
        with st.spinner(f"Parsing and scanning `{up_evtx.name}` locally..."):
            eids = dry_run.parse_event_id_filter(eid_raw)
            parsed_events, parse_msg = dry_run.parse_evtx_bytes(
                up_evtx.getvalue(),
                max_events=int(max_ev),
                event_ids=eids,
                normalize_ecs=normalize_ecs,
            )
            if parsed_events is None:
                st.session_state[evtx_res_key] = {"error": parse_msg}
            elif not parsed_events:
                st.session_state[evtx_res_key] = {
                    "error": f"No matching events found in `{up_evtx.name}` ({parse_msg}). Check your Event ID filter."
                }
            else:
                eval_results, eval_msg = dry_run.evaluate_sigma_events(yaml_text, parsed_events)
                if eval_results is None:
                    st.session_state[evtx_res_key] = {"error": eval_msg}
                else:
                    st.session_state[evtx_res_key] = {
                        "results": eval_results,
                        "note": f"`{up_evtx.name}` · {parse_msg}",
                    }
        st.session_state.pop(evtx_fix_key, None)

    if evtx_res_key in st.session_state:
        res_data = st.session_state[evtx_res_key]
        if "error" in res_data:
            st.error(res_data["error"], icon=":material/error:")
        else:
            results = res_data["results"]
            _render_eval_results(results, source_note=res_data.get("note", ""))
            if st.button(
                "Save EVTX sample as regression fixture",
                icon=":material/save:",
                key=f"{key_prefix}_evtx_save_fix_btn",
                help="Saves up to 10 matched attack events and 10 unmatched benign events as a compact regression fixture.",
            ):
                attack_evs = [r["event"] for r in results if r["matched"]][:10]
                benign_evs = [r["event"] for r in results if not r["matched"]][:10]
                saved_path = on_save_fixture(attack_evs, benign_evs)
                st.session_state[evtx_fix_key] = (
                    f"Saved {len(attack_evs)} attack + {len(benign_evs)} benign EVTX fixture(s) to `{saved_path}`."
                )

    if evtx_fix_key in st.session_state:
        st.success(st.session_state[evtx_fix_key], icon=":material/check_circle:")


@st.fragment
def render_dry_run_tester(
    campaign_slug: str,
    idx: int,
    rule: sigma_engine.SigmaRuleItem,
    model_name: str | None = None,
) -> None:
    """Fragment-isolated local dry-run log tester (JSON/ECS/XML + .evtx) and regression runner for one pack rule."""
    st.caption(
        "Evaluates this Sigma rule locally in Python (`pySigma` AST) with zero API cost. "
        "Paste JSON / ECS / Windows Event XML or upload a real `.evtx` log file."
    )

    log_key = f"dryrun_json_{idx}_{rule.rule_slug}"
    pending_key = f"pending_dryrun_{idx}_{rule.rule_slug}"
    result_key = f"dryrun_res_{idx}_{rule.rule_slug}"
    norm_key = f"dryrun_norm_{idx}_{rule.rule_slug}"
    fixture_msg_key = f"dryrun_fixmsg_{idx}_{rule.rule_slug}"

    if pending_key in st.session_state:
        st.session_state[log_key] = st.session_state.pop(pending_key)

    normalize_ecs = st.toggle(
        "Auto-normalize ECS fields (e.g., process.executable → Image)",
        value=True,
        key=norm_key,
    )

    tab_paste, tab_evtx = st.tabs(["Paste JSON / XML", "Upload .evtx file"])

    existing_fixture = dry_run.load_rule_fixture(campaign_slug, rule.rule_slug)

    with tab_paste:
        sample_log_input = st.text_area(
            "Sample telemetry logs in JSON or Windows Event XML",
            key=log_key,
            height=160,
            label_visibility="collapsed",
            placeholder=(
                '{"EventID": 1, "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", '
                '"CommandLine": "nltest.exe /dclist:"}'
            ),
        )

        with st.container(horizontal=True):
            if st.button(
                "Run dry-run",
                key=f"dryrun_btn_{idx}_{rule.rule_slug}",
                icon=":material/play_arrow:",
                type="primary",
            ):
                parsed_events, parse_msg = dry_run.parse_log_input(sample_log_input, normalize_ecs=normalize_ecs)
                if not parsed_events:
                    st.session_state[result_key] = {"error": parse_msg}
                else:
                    eval_results, eval_msg = dry_run.evaluate_sigma_events(rule.sigma_rule_yaml, parsed_events)
                    if eval_results is None:
                        st.session_state[result_key] = {"error": eval_msg}
                    else:
                        st.session_state[result_key] = {"results": eval_results}
                st.session_state.pop(fixture_msg_key, None)

            if st.button(
                "Draft sample logs (AI)",
                key=f"gen_logs_btn_{idx}_{rule.rule_slug}",
                icon=":material/auto_awesome:",
                help="Optional: Uses Vertex AI to draft one attack event and one benign event matching this rule's fields.",
            ):
                with st.spinner("Drafting sample attack and benign logs..."):
                    pair, gen_msg = dry_run.generate_sample_logs_for_rule(rule, model_name=model_name)
                    if pair is None:
                        st.session_state[result_key] = {"error": gen_msg}
                    else:
                        try:
                            combined = [json.loads(pair.attack_event_json), json.loads(pair.benign_event_json)]
                            st.session_state[pending_key] = json.dumps(combined, indent=2)
                        except json.JSONDecodeError:
                            st.session_state[pending_key] = f"{pair.attack_event_json}\n{pair.benign_event_json}"
                        st.session_state.pop(result_key, None)
                        st.rerun(scope="fragment")

            if st.button(
                "Save as regression fixture",
                key=f"save_fix_btn_{idx}_{rule.rule_slug}",
                icon=":material/save:",
                disabled=not sample_log_input.strip(),
                help="Saves matched events as expected alerts and unmatched events as benign baselines.",
            ):
                parsed_events, parse_msg = dry_run.parse_log_input(sample_log_input, normalize_ecs=normalize_ecs)
                if not parsed_events:
                    st.session_state[fixture_msg_key] = ("error", parse_msg)
                else:
                    eval_results, eval_msg = dry_run.evaluate_sigma_events(rule.sigma_rule_yaml, parsed_events)
                    if eval_results is None:
                        st.session_state[fixture_msg_key] = ("error", eval_msg)
                    else:
                        attack_evs = [r["event"] for r in eval_results if r["matched"]]
                        benign_evs = [r["event"] for r in eval_results if not r["matched"]]
                        saved_path = dry_run.save_rule_fixture(campaign_slug, rule.rule_slug, attack_evs, benign_evs)
                        st.session_state[fixture_msg_key] = (
                            "success",
                            f"Saved {len(attack_evs)} attack + {len(benign_evs)} benign fixture(s) to `{saved_path}`.",
                        )
                        existing_fixture = dry_run.load_rule_fixture(campaign_slug, rule.rule_slug)

        if fixture_msg_key in st.session_state:
            level, msg = st.session_state[fixture_msg_key]
            if level == "success":
                st.success(msg, icon=":material/check_circle:")
            else:
                st.error(msg, icon=":material/error:")

        if result_key in st.session_state:
            res_data = st.session_state[result_key]
            if "error" in res_data:
                st.error(res_data["error"], icon=":material/error:")
            else:
                _render_eval_results(res_data["results"])

    with tab_evtx:
        _render_single_rule_evtx_tab(
            yaml_text=rule.sigma_rule_yaml,
            key_prefix=f"pack_{idx}_{rule.rule_slug}",
            normalize_ecs=normalize_ecs,
            on_save_fixture=lambda atk, ben: dry_run.save_rule_fixture(campaign_slug, rule.rule_slug, atk, ben),
        )
        existing_fixture = dry_run.load_rule_fixture(campaign_slug, rule.rule_slug)

    if existing_fixture is not None:
        with st.container(border=True):
            reg_col1, reg_col2 = st.columns([2.5, 1.2], vertical_alignment="center")
            with reg_col1:
                st.caption(
                    f"Saved regression suite: **{len(existing_fixture.attack_events)} attack** · "
                    f"**{len(existing_fixture.benign_events)} benign** (updated {existing_fixture.updated_at})"
                )
            with reg_col2:
                if st.button(
                    "Run regression suite",
                    key=f"run_reg_btn_{idx}_{rule.rule_slug}",
                    icon=":material/verified:",
                    width="stretch",
                ):
                    reg = dry_run.run_rule_regression_tests(rule.sigma_rule_yaml, existing_fixture)
                    if reg["passed"]:
                        st.success(
                            f"Passed: {reg['attack_passed']}/{reg['attack_total']} attack alerts, "
                            f"{reg['benign_passed']}/{reg['benign_total']} benign clean.",
                            icon=":material/check_circle:",
                        )
                    else:
                        st.error("Failed: " + " | ".join(reg["failures"]), icon=":material/error:")


@st.fragment
def render_sigmahq_overlap(idx: int, rule: sigma_engine.SigmaRuleItem) -> None:
    """Fragment-isolated SigmaHQ community rule overlap checker (zero API key required)."""
    res_key = f"sigmahq_res_{idx}_{rule.rule_slug}"
    err_key = f"sigmahq_err_{idx}_{rule.rule_slug}"
    yaml_preview_key = f"sigmahq_preview_{idx}_{rule.rule_slug}"

    st.space("small")
    st.markdown("**SigmaHQ community overlap**")
    st.caption("Checks the official `SigmaHQ/sigma` repository (cached 24h, no API key needed) for similar rules.")
    if st.button(
        "Check SigmaHQ overlap",
        key=f"sigmahq_btn_{idx}_{rule.rule_slug}",
        icon=":material/compare_arrows:",
    ):
        with st.spinner("Searching official SigmaHQ/sigma index..."):
            matches, status = intel_enrichment.search_sigmahq_overlap(
                rule.rule_slug, rule.mitre_technique, rule.sigma_rule_yaml, limit=6
            )
            if not matches and ("Failed" in status or "rate limit" in status.lower()):
                st.session_state[err_key] = status
                st.session_state.pop(res_key, None)
            else:
                st.session_state[res_key] = matches
                st.session_state.pop(err_key, None)

    if err_key in st.session_state:
        st.error(st.session_state[err_key], icon=":material/error:")
    elif res_key in st.session_state:
        matches = st.session_state[res_key]
        if not matches:
            st.success("No closely overlapping official SigmaHQ rules found.", icon=":material/check_circle:")
        else:
            st.caption(f"Found {len(matches)} potentially similar official SigmaHQ rule(s):")
            for m in matches:
                st.markdown(
                    f"- [{m['rule_file']}]({m['github_url']}) · `{m['category']}` *(matched: {m['matched_terms']})*"
                )
            preview_labels = [m["rule_file"] for m in matches]
            chosen_idx = st.selectbox(
                "Preview official SigmaHQ YAML",
                options=range(len(matches)),
                format_func=lambda i: preview_labels[i],
                key=f"sigmahq_pick_{idx}_{rule.rule_slug}",
            )
            if st.button("Load SigmaHQ YAML", key=f"sigmahq_load_{idx}_{rule.rule_slug}", icon=":material/code:"):
                with st.spinner("Fetching official SigmaHQ rule YAML..."):
                    raw_yaml, msg = intel_enrichment.fetch_sigmahq_rule_yaml(matches[chosen_idx]["raw_url"])
                    if raw_yaml:
                        st.session_state[yaml_preview_key] = (matches[chosen_idx]["rule_file"], raw_yaml)
                    else:
                        st.error(msg, icon=":material/error:")
            if yaml_preview_key in st.session_state:
                fname, raw_yaml = st.session_state[yaml_preview_key]
                st.caption(f"Official SigmaHQ rule: `{fname}`")
                st.code(raw_yaml, language="yaml")


@st.fragment
def render_atomic_red_team_ideas(idx: int, rule: sigma_engine.SigmaRuleItem) -> None:
    """Fragment-isolated Atomic Red Team test idea lookup (zero API key, 24h cached, read-only metadata)."""
    res_key = f"atomic_res_{idx}_{rule.rule_slug}"
    err_key = f"atomic_err_{idx}_{rule.rule_slug}"
    status_key = f"atomic_status_{idx}_{rule.rule_slug}"

    st.space("small")
    st.markdown("**Atomic Red Team test ideas**")
    st.caption(
        "Fetches official `redcanaryco/atomic-red-team` test descriptions & links for this ATT&CK technique "
        "(cached 24h, no API key, read-only)."
    )
    if st.button(
        "Load Atomic Red Team tests",
        key=f"atomic_btn_{idx}_{rule.rule_slug}",
        icon=":material/science:",
    ):
        with st.spinner("Fetching Atomic Red Team technique tests..."):
            tests_list, status_msg = intel_enrichment.fetch_atomic_red_team_tests(
                rule.mitre_technique, yaml_text=rule.sigma_rule_yaml, limit=6
            )
            if not tests_list:
                st.session_state[err_key] = status_msg
                st.session_state.pop(res_key, None)
            else:
                st.session_state[res_key] = tests_list
                st.session_state[status_key] = status_msg
                st.session_state.pop(err_key, None)

    if err_key in st.session_state:
        st.caption(st.session_state[err_key])
    elif res_key in st.session_state:
        tests_list = st.session_state[res_key]
        tech_id = tests_list[0]["technique_id"]
        st.caption(
            f"Found {len(tests_list)} Atomic test(s) for `{tech_id}` — "
            f"[Open full technique guide on GitHub]({tests_list[0]['github_url']})"
        )
        for t in tests_list:
            with st.container(border=True):
                st.markdown(f"**#{t['test_number']}. {t['name']}**")
                with st.container(horizontal=True):
                    for plat in t["platforms"][:3]:
                        st.badge(plat, color="blue")
                    st.badge(f"executor: {t['executor']}", color="gray")
                    if t["elevation_required"]:
                        st.badge("admin/root", color="orange")
                if t["description"]:
                    st.caption(t["description"])
                st.markdown(f"[Docs]({t['github_url']}) · [Test YAML]({t['yaml_url']})")


@st.fragment
def render_library_dry_run_tester(
    rule: rule_library.LibraryRule,
    model_name: str | None = None,
) -> None:
    """Fragment-isolated local pySigma AST dry-run (JSON/ECS/XML + .evtx) & regression tester for a library rule."""
    st.caption(
        "Evaluates this library rule locally in Python (`pySigma` AST) with zero API cost. "
        "Paste JSON / ECS / Windows Event XML or upload a real `.evtx` file."
    )

    lid = rule.library_id
    log_key = f"lib_dryrun_json_{lid}"
    pending_key = f"lib_pending_dryrun_{lid}"
    result_key = f"lib_dryrun_res_{lid}"
    norm_key = f"lib_dryrun_norm_{lid}"
    fixture_msg_key = f"lib_dryrun_fixmsg_{lid}"

    if pending_key in st.session_state:
        st.session_state[log_key] = st.session_state.pop(pending_key)

    normalize_ecs = st.toggle(
        "Auto-normalize ECS fields (e.g., process.executable → Image)",
        value=True,
        key=norm_key,
    )

    tab_paste, tab_evtx = st.tabs(["Paste JSON / XML", "Upload .evtx file"])
    existing_fixture = rule_library.load_library_fixture(lid)

    with tab_paste:
        sample_log_input = st.text_area(
            "Sample telemetry logs in JSON or Windows Event XML",
            key=log_key,
            height=160,
            label_visibility="collapsed",
            placeholder=(
                '{"EventID": 1, "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", '
                '"CommandLine": "nltest.exe /dclist:"}'
            ),
        )

        with st.container(horizontal=True):
            if st.button("Run dry-run", key=f"lib_dryrun_btn_{lid}", icon=":material/play_arrow:", type="primary"):
                parsed_events, parse_msg = dry_run.parse_log_input(sample_log_input, normalize_ecs=normalize_ecs)
                if not parsed_events:
                    st.session_state[result_key] = {"error": parse_msg}
                else:
                    eval_results, eval_msg = dry_run.evaluate_sigma_events(rule.sigma_rule_yaml, parsed_events)
                    if eval_results is None:
                        st.session_state[result_key] = {"error": eval_msg}
                    else:
                        st.session_state[result_key] = {"results": eval_results}
                st.session_state.pop(fixture_msg_key, None)

            if st.button(
                "Draft sample logs (AI)",
                key=f"lib_gen_logs_btn_{lid}",
                icon=":material/auto_awesome:",
                help="Optional: Uses Vertex AI to draft one attack event and one benign event matching this rule's fields.",
            ):
                with st.spinner("Drafting sample attack and benign logs..."):
                    pair, gen_msg = dry_run.generate_sample_logs_for_rule(
                        library_rule_to_item(rule), model_name=model_name
                    )
                    if pair is None:
                        st.session_state[result_key] = {"error": gen_msg}
                    else:
                        try:
                            combined = [json.loads(pair.attack_event_json), json.loads(pair.benign_event_json)]
                            st.session_state[pending_key] = json.dumps(combined, indent=2)
                        except json.JSONDecodeError:
                            st.session_state[pending_key] = f"{pair.attack_event_json}\n{pair.benign_event_json}"
                        st.session_state.pop(result_key, None)
                        st.rerun(scope="fragment")

            if st.button(
                "Save as regression fixture",
                key=f"lib_save_fix_btn_{lid}",
                icon=":material/save:",
                disabled=not sample_log_input.strip(),
                help="Saves matched events as expected alerts and unmatched events as benign baselines in output/rule_library/tests/.",
            ):
                parsed_events, parse_msg = dry_run.parse_log_input(sample_log_input, normalize_ecs=normalize_ecs)
                if not parsed_events:
                    st.session_state[fixture_msg_key] = ("error", parse_msg)
                else:
                    eval_results, eval_msg = dry_run.evaluate_sigma_events(rule.sigma_rule_yaml, parsed_events)
                    if eval_results is None:
                        st.session_state[fixture_msg_key] = ("error", eval_msg)
                    else:
                        attack_evs = [r["event"] for r in eval_results if r["matched"]]
                        benign_evs = [r["event"] for r in eval_results if not r["matched"]]
                        saved_path = rule_library.save_library_fixture(lid, attack_evs, benign_evs)
                        st.session_state[fixture_msg_key] = (
                            "success",
                            f"Saved {len(attack_evs)} attack + {len(benign_evs)} benign fixture(s) to `{saved_path}`.",
                        )
                        existing_fixture = rule_library.load_library_fixture(lid)

        if fixture_msg_key in st.session_state:
            level, msg = st.session_state[fixture_msg_key]
            if level == "success":
                st.success(msg, icon=":material/check_circle:")
            else:
                st.error(msg, icon=":material/error:")

        if result_key in st.session_state:
            res_data = st.session_state[result_key]
            if "error" in res_data:
                st.error(res_data["error"], icon=":material/error:")
            else:
                _render_eval_results(res_data["results"])

    with tab_evtx:
        _render_single_rule_evtx_tab(
            yaml_text=rule.sigma_rule_yaml,
            key_prefix=f"lib_{lid}",
            normalize_ecs=normalize_ecs,
            on_save_fixture=lambda atk, ben: rule_library.save_library_fixture(lid, atk, ben),
        )
        existing_fixture = rule_library.load_library_fixture(lid)

    if existing_fixture is not None:
        with st.container(border=True):
            reg_c1, reg_c2 = st.columns([2.5, 1.2], vertical_alignment="center")
            with reg_c1:
                st.caption(
                    f"Saved regression suite: **{len(existing_fixture.attack_events)} attack** · "
                    f"**{len(existing_fixture.benign_events)} benign** (updated {existing_fixture.updated_at})"
                )
            with reg_c2:
                if st.button(
                    "Run regression suite",
                    key=f"lib_run_reg_btn_{lid}",
                    icon=":material/verified:",
                    width="stretch",
                ):
                    reg = dry_run.run_rule_regression_tests(rule.sigma_rule_yaml, existing_fixture)
                    if reg["passed"]:
                        st.success(
                            f"Passed: {reg['attack_passed']}/{reg['attack_total']} attack alerts, "
                            f"{reg['benign_passed']}/{reg['benign_total']} benign clean.",
                            icon=":material/check_circle:",
                        )
                    else:
                        st.error("Failed: " + " | ".join(reg["failures"]), icon=":material/error:")


@st.fragment
def render_campaign_dry_run(pkg: sigma_engine.DetectionPackage) -> None:
    """Fragment-isolated batch tester (JSON/ECS/XML + Windows .evtx) running against every rule in the pack."""
    st.caption(
        "Paste JSON / JSONL / ECS / Windows Event XML logs or upload a lab `.evtx` file to see which rules across the kill chain fire."
    )

    batch_key = f"batch_dryrun_input_{pkg.campaign_slug}"
    batch_norm_key = f"batch_dryrun_norm_{pkg.campaign_slug}"
    batch_res_key = f"batch_dryrun_res_{pkg.campaign_slug}"

    normalize_ecs = st.toggle(
        "Auto-normalize ECS fields",
        value=True,
        key=batch_norm_key,
    )

    tab_paste, tab_evtx = st.tabs(["Paste JSON / XML", "Upload .evtx file"])

    with tab_paste:
        batch_text = st.text_area(
            "Telemetry log batch for all rules",
            key=batch_key,
            height=180,
            label_visibility="collapsed",
            placeholder='[{"EventID": 1, "Image": "C:\\\\Windows\\\\System32\\\\nltest.exe", "CommandLine": "nltest.exe /dclist:"}]',
        )

        if st.button(
            "Test against all rules",
            key=f"batch_run_btn_{pkg.campaign_slug}",
            icon=":material/play_arrow:",
            type="primary",
            disabled=not batch_text.strip(),
        ):
            parsed_events, parse_msg = dry_run.parse_log_input(batch_text, normalize_ecs=normalize_ecs)
            if not parsed_events:
                st.session_state[batch_res_key] = {"error": parse_msg}
            else:
                st.session_state[batch_res_key] = {
                    "event_count": len(parsed_events),
                    "note": "Pasted log batch",
                    "summary": dry_run.evaluate_package_events(pkg, parsed_events),
                }

    with tab_evtx:
        up_evtx = st.file_uploader(
            "Upload Windows Event Log (.evtx) to test against all pack rules",
            type=["evtx"],
            label_visibility="collapsed",
            key=f"batch_evtx_upload_{pkg.campaign_slug}",
        )
        bc1, bc2, bc3 = st.columns([1.2, 1.8, 1.4], vertical_alignment="bottom")
        with bc1:
            max_ev = st.number_input(
                "Max events",
                min_value=10,
                max_value=5000,
                value=500,
                step=50,
                key=f"batch_evtx_max_{pkg.campaign_slug}",
            )
        with bc2:
            eid_raw = st.text_input(
                "Filter Event IDs (optional)",
                placeholder="e.g. 1, 3, 11, 4688",
                key=f"batch_evtx_eids_{pkg.campaign_slug}",
            )
        with bc3:
            scan_btn = st.button(
                "Scan .evtx vs all rules",
                icon=":material/play_arrow:",
                type="primary",
                width="stretch",
                disabled=up_evtx is None,
                key=f"batch_evtx_run_{pkg.campaign_slug}",
            )
        if scan_btn and up_evtx is not None:
            with st.spinner(f"Parsing `{up_evtx.name}` and testing against {len(pkg.rules)} rule(s)..."):
                eids = dry_run.parse_event_id_filter(eid_raw)
                parsed_events, parse_msg = dry_run.parse_evtx_bytes(
                    up_evtx.getvalue(),
                    max_events=int(max_ev),
                    event_ids=eids,
                    normalize_ecs=normalize_ecs,
                )
                if parsed_events is None:
                    st.session_state[batch_res_key] = {"error": parse_msg}
                elif not parsed_events:
                    st.session_state[batch_res_key] = {
                        "error": f"No matching events found in `{up_evtx.name}` ({parse_msg})."
                    }
                else:
                    st.session_state[batch_res_key] = {
                        "event_count": len(parsed_events),
                        "note": f"`{up_evtx.name}` · {parse_msg}",
                        "summary": dry_run.evaluate_package_events(pkg, parsed_events),
                    }

    if batch_res_key in st.session_state:
        data = st.session_state[batch_res_key]
        if "error" in data:
            st.error(data["error"], icon=":material/error:")
        else:
            summary = data["summary"]
            triggered_rules = sum(1 for row in summary if row["matched_count"] > 0)
            note_suffix = f" ({data['note']})" if data.get("note") else ""
            st.caption(
                f"Evaluated **{data['event_count']}** event(s){note_suffix} against **{len(summary)}** rule(s) — "
                f"**{triggered_rules}** rule(s) triggered."
            )
            rows = [
                {
                    "#": row["rule_index"],
                    "Phase": row["kill_chain_phase"],
                    "Rule": f"{row['rule_slug']}.yml",
                    "Status": (
                        f"Error: {row['error']}"
                        if row["error"]
                        else (
                            f"Alert ({row['matched_count']}/{row['total_events']})"
                            if row["matched_count"]
                            else "No alert"
                        )
                    ),
                    "Matched events": (
                        ", ".join(f"#{n}" for n in row["matched_indices"][:12])
                        + (f" (+{len(row['matched_indices']) - 12} more)" if len(row["matched_indices"]) > 12 else "")
                        if row["matched_indices"]
                        else "—"
                    ),
                }
                for row in summary
            ]
            st.dataframe(
                rows,
                width="stretch",
                hide_index=True,
                alt="Campaign-wide dry-run results showing which kill-chain rules triggered on the pasted or EVTX logs",
            )
