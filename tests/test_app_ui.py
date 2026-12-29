"""Streamlit AppTest UI smoke tests for the minimalist redesigned app.py."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

import ingestion
import rule_library
import sigma_engine

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")

SYNTHETIC_YAML = """title: Synthetic UI Test Rule
id: 44444444-5555-6666-7777-888888888888
status: experimental
description: Benign synthetic rule for Streamlit AppTest verification.
date: 2026-12-09
tags:
    - attack.discovery
    - attack.t1046
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\diag_tool.exe'
    condition: selection
falsepositives:
    - Authorized diagnostic checks
level: low
"""


class TestAppUI(unittest.TestCase):
    def test_initial_render_and_sample_load(self) -> None:
        at = AppTest.from_file(APP_PATH, default_timeout=15).run()
        self.assertFalse(at.exception, f"Initial render failed: {at.exception}")

        sample_btns = [b for b in at.button if "Load sample" in b.label]
        self.assertEqual(len(sample_btns), 1)
        sample_btns[0].click().run()
        self.assertFalse(at.exception)
        self.assertEqual(at.session_state["cti_text"], ingestion.SAMPLE_REPORT)

        # Open the "How it works" guide view via the header Guide button
        guide_btns = [b for b in at.button if b.label == "Guide"]
        self.assertEqual(len(guide_btns), 1)
        guide_btns[0].click().run()
        self.assertFalse(at.exception, f"Guide view failed: {at.exception}")
        self.assertEqual(at.session_state["active_view"], "How it works")

    def test_pack_workspace_tabs_editor_and_dry_run_fragments(self) -> None:
        pkg = sigma_engine.DetectionPackage(
            campaign_slug="ui_smoke_campaign",
            campaign_summary="Synthetic UI smoke test campaign.",
            source_label="AppTest",
            rules=[
                sigma_engine.SigmaRuleItem(
                    rule_slug="ui_smoke_rule",
                    kill_chain_phase="Discovery",
                    mitre_technique="T1046 - Network Service Discovery",
                    hunt_hypothesis="Verify minimalist pack view, YAML editor, and dry-run fragments.",
                    required_telemetry=["Sysmon Event ID 1"],
                    false_positives=["Admin scripts"],
                    sigma_rule_yaml=SYNTHETIC_YAML,
                )
            ],
        )

        at = AppTest.from_file(APP_PATH, default_timeout=15)
        at.session_state["last_pkg"] = pkg
        at.session_state["active_view"] = "Detection pack"
        at.run()
        self.assertFalse(at.exception, f"Pack workspace render failed: {at.exception}")
        self.assertEqual(len(at.dataframe), 1)
        self.assertIn("Quality", list(at.dataframe[0].value.columns))

        # Manual YAML editor is directly accessible in the "Edit & tune" tab
        self.assertEqual(
            at.text_area(key="yaml_editor_1_ui_smoke_rule").value.strip(),
            SYNTHETIC_YAML.strip(),
        )

        # Single-rule dry-run fragment with ECS-normalized JSON logs
        ecs_logs = json.dumps(
            [
                {"process": {"executable": "C:\\Tools\\diag_tool.exe"}},
                {"process": {"executable": "C:\\Windows\\System32\\notepad.exe"}},
            ]
        )
        at.text_area(key="dryrun_json_1_ui_smoke_rule").set_value(ecs_logs).run()
        at.button(key="dryrun_btn_1_ui_smoke_rule").click().run()
        self.assertFalse(at.exception, f"Single-rule dry-run failed: {at.exception}")
        self.assertTrue(any("Alert triggered" in e.value for e in at.error))
        self.assertTrue(any("No alert" in s.value for s in at.success))

        # Campaign-wide dry-run fragment ("Test all rules" tab)
        at.text_area(key="batch_dryrun_input_ui_smoke_campaign").set_value(ecs_logs).run()
        at.button(key="batch_run_btn_ui_smoke_campaign").click().run()
        self.assertFalse(at.exception, f"Campaign-wide dry-run failed: {at.exception}")
        self.assertEqual(len(at.dataframe), 2)

    def test_generate_button_transitions_to_detection_pack_without_widget_error(self) -> None:
        mock_pkg = sigma_engine.DetectionPackage(
            campaign_slug="generated_transition_test",
            campaign_summary="Verifies generating a pack transitions cleanly to Detection pack.",
            source_label="Mocked CTI",
            rules=[
                sigma_engine.SigmaRuleItem(
                    rule_slug="mock_rule_one",
                    kill_chain_phase="Discovery",
                    mitre_technique="T1046 - Network Service Discovery",
                    hunt_hypothesis="Mock hunt hypothesis.",
                    required_telemetry=["Sysmon Event ID 1"],
                    false_positives=["Admin scripts"],
                    sigma_rule_yaml=SYNTHETIC_YAML,
                )
            ],
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            orig_save = sigma_engine.save_package_to_disk
            with (
                patch("sigma_engine.generate_kill_chain_package", return_value=(mock_pkg, "OK")) as mock_gen,
                patch("sigma_engine.save_package_to_disk", side_effect=lambda p: orig_save(p, output_root=tmp_root)),
            ):
                at = AppTest.from_file(APP_PATH, default_timeout=15).run()
                at.selectbox(key="vertex_model_ctrl").select("gemini-3.1-pro-preview").run()
                sample_btn = next(b for b in at.button if "Load sample" in b.label)
                sample_btn.click().run()
                at.selectbox(key="gen_rule_depth").select("Focused (1–2 high-signal)").run()
                at.selectbox(key="gen_target_env").select("Windows").run()
                gen_btn = next(b for b in at.button if "Generate detection pack" in b.label)
                gen_btn.click().run()
                self.assertFalse(at.exception, f"Generate click raised exception: {at.exception}")
                self.assertEqual(at.session_state["active_view"], "Detection pack")
                self.assertIsNotNone(at.session_state["last_pkg"])
                _, gen_kwargs = mock_gen.call_args
                self.assertEqual(gen_kwargs["rule_depth"], "Focused (1–2 high-signal)")
                self.assertEqual(gen_kwargs["target_env"], "Windows")
                self.assertEqual(gen_kwargs["model_name"], "gemini-3.1-pro-preview")

    def test_virustotal_modal_and_append_enrichment_to_report(self) -> None:
        sample_hash = "a" * 64
        mock_vt = {
            "indicator": sample_hash,
            "ioc_type": "sha256",
            "found": True,
            "vt_gui_url": f"https://www.virustotal.com/gui/file/{sample_hash}",
            "verdict": "Malicious",
            "malicious": 45,
            "suspicious": 1,
            "harmless": 0,
            "undetected": 24,
            "total_engines": 70,
            "threat_label": "trojan.demo/loader",
            "summary_meta": {"Type": "Win32 EXE", "Size": "120.0 KB", "Last Analysis": "2026-12-09 10:00 UTC"},
            "pe_info": {"OriginalFileName": "diag_tool.exe", "Signer": "Unsigned"},
            "names": ["diag_tool.exe"],
            "tags": ["peexe"],
            "vendor_results": [{"Vendor": "AlphaAV", "Category": "Malicious", "Result": "Trojan.Demo"}],
            "behavior": {"command_executions": ["diag_tool.exe --probe"]},
            "cached": False,
            "error": None,
        }
        mock_abuse = {
            "indicator": sample_hash,
            "ioc_type": "sha256",
            "source": "MalwareBazaar",
            "found": True,
            "signature": "DemoLoader",
            "tags": ["exe"],
            "yara_rules": ["win_demo"],
            "cached": False,
            "error": None,
        }
        with (
            patch("intel_enrichment.lookup_virustotal", return_value=mock_vt),
            patch("intel_enrichment.lookup_abusech", return_value=mock_abuse),
        ):
            at = AppTest.from_file(APP_PATH, default_timeout=15)
            at.session_state["cti_text"] = f"Sample note with hash {sample_hash}"
            at.run()
            self.assertFalse(at.exception)

            at.button(key="open_vt_modal_btn").click().run()
            self.assertFalse(at.exception, f"Opening VT modal failed: {at.exception}")

            at.button(key=f"append_intel_btn_{sample_hash}").click().run()
            self.assertFalse(at.exception, f"Appending VT intel failed: {at.exception}")
            self.assertIn("Threat Intel Enrichment Context", at.session_state["cti_text"])
            self.assertIn("diag_tool.exe --probe", at.session_state["cti_text"])

    def test_rule_library_view_filtering_and_bulk_tests(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lib_root = Path(tmpdir) / "rule_library"
            r1, _ = rule_library.import_yaml_to_library(
                SYNTHETIC_YAML,
                rule_slug="ui_lib_rule",
                status="Production",
                custom_tags=["windows", "lab"],
                notes="Verified UI library rule",
                library_root=lib_root,
            )
            assert r1 is not None
            rule_library.save_library_fixture(
                r1.library_id,
                attack_events=[{"Image": "C:\\Tools\\diag_tool.exe"}],
                benign_events=[{"Image": "C:\\Windows\\System32\\notepad.exe"}],
                library_root=lib_root,
            )

            orig_load = rule_library.load_library
            orig_load_fix = rule_library.load_library_fixture
            orig_load_tags = rule_library.load_saved_tags
            orig_run_all = rule_library.run_all_library_regression_tests
            with (
                patch("rule_library.load_library", side_effect=lambda library_root=None: orig_load(lib_root)),
                patch("rule_library.load_library_fixture", side_effect=lambda lid, library_root=None: orig_load_fix(lid, lib_root)),
                patch("rule_library.load_saved_tags", side_effect=lambda library_root=None: orig_load_tags(lib_root)),
                patch(
                    "rule_library.run_all_library_regression_tests",
                    side_effect=lambda rules, library_root=None: orig_run_all(rules, lib_root),
                ),
            ):
                at = AppTest.from_file(APP_PATH, default_timeout=15)
                at.session_state["active_view"] = "Rule library"
                at.run()
                self.assertFalse(at.exception, f"Rule library view failed: {at.exception}")
                self.assertEqual(len(at.data_editor), 1)
                self.assertIn("Select", list(at.data_editor[0].value.columns))
                self.assertIn("Status", list(at.data_editor[0].value.columns))
                # Custom tag autocomplete multiselect is pre-populated with previously saved tags
                meta_tags_widget = at.multiselect(key=f"lib_meta_tags_{r1.library_id}")
                self.assertIn("windows", meta_tags_widget.options)
                self.assertIn("lab", meta_tags_widget.options)

                at.button(key="lib_run_all_tests_btn").click().run()
                self.assertFalse(at.exception, f"Bulk library test click failed: {at.exception}")
                self.assertEqual(at.session_state["lib_bulk_test_res"]["passed"], 1)

    def test_stale_detection_package_rehydrates_without_attribute_error(self) -> None:
        base_pkg = sigma_engine.DetectionPackage(
            campaign_slug="legacy_hot_reload_pack",
            campaign_summary="Simulates a stale pre-enrichment DetectionPackage.",
            source_label="AppTest",
            rules=[
                sigma_engine.SigmaRuleItem(
                    rule_slug="legacy_rule",
                    kill_chain_phase="Discovery",
                    mitre_technique="T1046 - Network Service Discovery",
                    hunt_hypothesis="Hunt for diagnostic tool.",
                    required_telemetry=["Sysmon Event ID 1"],
                    false_positives=["Admin checks"],
                    sigma_rule_yaml=SYNTHETIC_YAML,
                )
            ],
        )

        class LegacyDetectionPackage:
            """Simulates a stale hot-reloaded DetectionPackage lacking enriched_cves/enriched_iocs."""

            def model_dump(self) -> dict:
                data = base_pkg.model_dump()
                data.pop("enriched_cves", None)
                data.pop("enriched_iocs", None)
                return data

        at = AppTest.from_file(APP_PATH, default_timeout=15)
        at.session_state["last_pkg"] = LegacyDetectionPackage()
        at.session_state["active_view"] = "Detection pack"
        at.run()
        self.assertFalse(at.exception, f"Stale DetectionPackage crashed UI: {at.exception}")
        self.assertIsInstance(at.session_state["last_pkg"], sigma_engine.DetectionPackage)
        self.assertEqual(at.session_state["last_pkg"].enriched_cves, [])
        self.assertEqual(at.session_state["last_pkg"].enriched_iocs, [])

    def test_pack_yaml_edit_shows_diff_and_undo_restores_previous_yaml(self) -> None:
        pkg = sigma_engine.DetectionPackage(
            campaign_slug="diff_undo_campaign",
            campaign_summary="Verifies before/after YAML diff and one-click undo.",
            source_label="AppTest",
            rules=[
                sigma_engine.SigmaRuleItem(
                    rule_slug="diff_undo_rule",
                    kill_chain_phase="Discovery",
                    mitre_technique="T1046 - Network Service Discovery",
                    hunt_hypothesis="Hunt for diagnostic tool.",
                    required_telemetry=["Sysmon Event ID 1"],
                    false_positives=["Admin checks"],
                    sigma_rule_yaml=SYNTHETIC_YAML,
                )
            ],
        )
        edited_yaml = SYNTHETIC_YAML.replace("level: low", "level: high")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            orig_save = sigma_engine.save_package_to_disk
            with patch(
                "sigma_engine.save_package_to_disk",
                side_effect=lambda p: orig_save(p, output_root=tmp_root),
            ):
                at = AppTest.from_file(APP_PATH, default_timeout=15)
                at.session_state["last_pkg"] = pkg
                at.session_state["active_view"] = "Detection pack"
                at.run()

                at.text_area(key="yaml_editor_1_diff_undo_rule").set_value(edited_yaml).run()
                at.button(key="save_yaml_btn_1_diff_undo_rule").click().run()
                self.assertFalse(at.exception, f"Save YAML failed: {at.exception}")
                self.assertIn("level: high", at.session_state["last_pkg"].rules[0].sigma_rule_yaml)
                # Unified diff is shown and Undo button is available
                self.assertTrue(any("-level: low" in c.value and "+level: high" in c.value for c in at.code))

                at.button(key="pack_undo_btn_1_diff_undo_rule").click().run()
                self.assertFalse(at.exception, f"Undo YAML failed: {at.exception}")
                self.assertIn("level: low", at.session_state["last_pkg"].rules[0].sigma_rule_yaml)

    def test_attack_map_view_renders_echarts_coverage_and_drilldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lib_root = Path(tmpdir) / "rule_library"
            r1, _ = rule_library.import_yaml_to_library(
                SYNTHETIC_YAML,
                rule_slug="map_test_rule",
                status="Production",
                custom_tags=["windows"],
                library_root=lib_root,
            )
            assert r1 is not None

            orig_load = rule_library.load_library
            with (
                patch("rule_library.load_library", side_effect=lambda library_root=None: orig_load(lib_root)),
                patch("sigma_engine.list_saved_packages", return_value=[]),
            ):
                at = AppTest.from_file(APP_PATH, default_timeout=15)
                at.session_state["active_view"] = "ATT&CK map"
                at.run()
                self.assertFalse(at.exception, f"ATT&CK map view failed: {at.exception}")
                self.assertEqual(at.session_state["attack_map_selected_tech"], "T1046")
                self.assertTrue(any("1 /" in m.value for m in at.metric))
                # Telemetry readiness tab renders logsource checklist dataframe cleanly alongside heatmap
                self.assertTrue(
                    any("Required Telemetry" in list(df.value.columns) for df in at.dataframe),
                    "Telemetry readiness checklist dataframe missing from ATT&CK map view",
                )


if __name__ == "__main__":
    unittest.main()
