"""Tests for sigma_engine validation, compilation, quality scoring, exports, and persistence."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from io import BytesIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import sigma_engine

GOOD_RULE_YAML = """title: Synthetic Diagnostic Tool Execution
id: 33333333-4444-5555-6666-777777777777
status: experimental
description: Benign synthetic rule used for automated validation and export tests.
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
        CommandLine|contains: '--scan-subnet'
    condition: selection
falsepositives:
    - Authorized network administrators
level: medium
"""

LOW_QUALITY_YAML = """title: Broad Rule Missing Metadata
logsource:
    product: windows
detection:
    selection:
        CommandLine: '*'
    condition: selection
"""


class TestSigmaEngine(unittest.TestCase):
    def test_sanitize_slug_strips_unsafe_characters(self) -> None:
        self.assertEqual(sigma_engine.sanitize_slug("../../Evil Campaign!! 2026"), "evil_campaign_2026")
        self.assertEqual(sigma_engine.sanitize_slug("   ", fallback="safe_default"), "safe_default")

    def test_normalize_sigma_yaml_fixes_attack_tactic_underscores_and_case(self) -> None:
        raw = "```yaml\ntags:\n  - attack.credential_access\n  - attack.lateral_movement\n  - attack.T1003.001\n```"
        normalized = sigma_engine.normalize_sigma_yaml(raw)
        self.assertIn("attack.credential-access", normalized)
        self.assertIn("attack.lateral-movement", normalized)
        self.assertIn("attack.t1003.001", normalized)
        self.assertNotIn("credential_access", normalized)

    def test_parse_sigma_check_issues_strips_temp_paths_and_tables(self) -> None:
        sample_out = (
            "=== Issues ===\n"
            "issue=InvalidATTACKTagIssue severity=medium description=Invalid MITRE ATT&CK tagging "
            "rule=C:\\Temp\\tmp123.yml tag=attack.credential_access\n"
            "+-------+-----------------------+\n"
        )
        parsed = sigma_engine._parse_sigma_check_issues(sample_out)
        self.assertEqual(len(parsed), 1)
        self.assertIn("MEDIUM", parsed[0])
        self.assertIn("attack.credential_access", parsed[0])
        self.assertNotIn("tmp123.yml", parsed[0])

    def test_validate_and_convert_sigma_yaml(self) -> None:
        ok, out = sigma_engine.validate_sigma_yaml(GOOD_RULE_YAML)
        self.assertTrue(ok, f"sigma check failed: {out}")

        lucene = sigma_engine.convert_sigma_yaml(GOOD_RULE_YAML, "lucene", "ecs_windows")
        self.assertNotIn("[Conversion Error]", lucene)
        self.assertTrue(lucene.strip())

    def test_list_installed_siem_targets(self) -> None:
        targets = sigma_engine.list_installed_siem_targets()
        self.assertIn("lucene", targets)
        self.assertIn("splunk", targets)
        self.assertIn("esql", targets)

    def test_list_compatible_pipelines_filters_by_backend(self) -> None:
        lucene_pipes = sigma_engine.list_compatible_pipelines("lucene")
        self.assertIn("ecs_windows", lucene_pipes)
        self.assertNotIn("splunk_windows", lucene_pipes)
        self.assertEqual(sigma_engine.default_pipeline_for_target("lucene", lucene_pipes), "ecs_windows")

        splunk_pipes = sigma_engine.list_compatible_pipelines("splunk")
        self.assertIn("sysmon", splunk_pipes)
        self.assertIn("splunk_windows", splunk_pipes)
        self.assertNotIn("ecs_windows", splunk_pipes)
        self.assertEqual(sigma_engine.default_pipeline_for_target("splunk", splunk_pipes), "sysmon")

        elastalert_pipes = sigma_engine.list_compatible_pipelines("elastalert")
        self.assertIn("sysmon", elastalert_pipes)
        self.assertNotIn("ecs_windows", elastalert_pipes)
        default_ea = sigma_engine.default_pipeline_for_target("elastalert", elastalert_pipes)
        self.assertEqual(default_ea, "sysmon")
        ea_query = sigma_engine.convert_sigma_yaml(GOOD_RULE_YAML, "elastalert", default_ea)
        self.assertNotIn("[Conversion Error]", ea_query)

    def test_analyze_rule_quality_scoring(self) -> None:
        high_q = sigma_engine.analyze_rule_quality(GOOD_RULE_YAML)
        self.assertTrue(high_q["schema_valid"])
        self.assertGreaterEqual(high_q["score"], 90)
        self.assertEqual(high_q["grade"], "A")

        low_q = sigma_engine.analyze_rule_quality(LOW_QUALITY_YAML)
        self.assertLess(low_q["score"], 60)
        self.assertTrue(len(low_q["warnings"]) >= 3)

    def test_navigator_combined_layer_zip_and_persistence(self) -> None:
        pkg1 = sigma_engine.DetectionPackage(
            campaign_slug="Campaign One!",
            campaign_summary="First synthetic campaign.",
            source_label="Unit Test 1",
            enriched_cves=[
                {
                    "cve_id": "CVE-2023-22527",
                    "in_kev": True,
                    "vendor": "Atlassian",
                    "product": "Confluence",
                    "name": "Template Injection RCE",
                    "ransomware_use": "Known",
                }
            ],
            enriched_iocs=[
                {
                    "indicator": "a" * 64,
                    "ioc_type": "sha256",
                    "vt_score": "42/70",
                    "vt_verdict": "Malicious",
                    "abusech": "MalwareBazaar: DemoFamily",
                    "original_filename": "diag_tool.exe",
                }
            ],
            rules=[
                sigma_engine.SigmaRuleItem(
                    rule_slug="Diag Rule One",
                    kill_chain_phase="Discovery",
                    mitre_technique="T1046 - Network Service Discovery",
                    hunt_hypothesis="Hunt for diagnostic tool subnet scanning.",
                    required_telemetry=["Sysmon Event ID 1"],
                    false_positives=["Admin diagnostics"],
                    sigma_rule_yaml=GOOD_RULE_YAML,
                )
            ],
        )
        pkg2 = pkg1.model_copy(deep=True)
        pkg2.campaign_slug = "campaign_two"

        combined = json.loads(sigma_engine.build_combined_navigator_layer([pkg1, pkg2]))
        self.assertEqual(combined["versions"]["layer"], "4.5")
        self.assertEqual(combined["techniques"][0]["techniqueID"], "T1046")
        self.assertEqual(combined["techniques"][0]["score"], 2)

        zip_bytes = sigma_engine.build_zip_bundle(pkg1, "lucene", "ecs_windows")
        with zipfile.ZipFile(BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            self.assertIn("kill_chain_hunt_report.md", names)
            self.assertIn("rules/01_diag_rule_one.yml", names)
            report_md = zf.read("kill_chain_hunt_report.md").decode("utf-8")
            self.assertIn("CVE-2023-22527", report_md)
            self.assertIn("DemoFamily", report_md)

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            saved_dir = sigma_engine.save_package_to_disk(pkg1, output_root=root)
            self.assertEqual(saved_dir.name, "campaign_one")

            # Also test legacy YAML-only folder reconstruction
            legacy_dir = root / "legacy_pack"
            legacy_dir.mkdir()
            (legacy_dir / "01_legacy_diag.yml").write_text(GOOD_RULE_YAML, encoding="utf-8")

            loaded = sigma_engine.list_saved_packages(output_root=root)
            slugs = {p.campaign_slug for _, p in loaded}
            self.assertEqual(slugs, {"campaign_one", "legacy_pack"})

            sigma_engine.delete_saved_package(saved_dir)
            remaining = {p.campaign_slug for _, p in sigma_engine.list_saved_packages(output_root=root)}
            self.assertEqual(remaining, {"legacy_pack"})

    def test_format_genai_error_messages(self) -> None:
        with patch.object(sigma_engine, "PROJECT_ID", None):
            msg_missing = sigma_engine.format_genai_error(RuntimeError("anything"))
            self.assertIn("GCP_PROJECT_ID", msg_missing)

        with patch.object(sigma_engine, "PROJECT_ID", "demo-ci-project"):
            msg = sigma_engine.format_genai_error(RuntimeError("429 RESOURCE_EXHAUSTED quota"))
            self.assertIn("429", msg)

            msg_404 = sigma_engine.format_genai_error(
                RuntimeError("404 NOT_FOUND model"), model_name="gemini-3.1-pro-preview"
            )
            self.assertIn("gemini-3.1-pro-preview", msg_404)

    def test_compute_yaml_diff(self) -> None:
        self.assertEqual(sigma_engine.compute_yaml_diff(GOOD_RULE_YAML, GOOD_RULE_YAML), "")
        modified = GOOD_RULE_YAML.replace("level: medium", "level: high")
        diff_txt = sigma_engine.compute_yaml_diff(GOOD_RULE_YAML, modified, "before.yml", "after.yml")
        self.assertIn("-level: medium", diff_txt)
        self.assertIn("+level: high", diff_txt)

    def test_normalize_remaps_deprecated_attack_v20_techniques(self) -> None:
        legacy_yaml = GOOD_RULE_YAML.replace("attack.t1046", "attack.t1562.001").replace(
            "attack.discovery", "attack.defense-impairment"
        )
        normalized = sigma_engine.normalize_sigma_yaml(legacy_yaml)
        if "T1562.001" not in sigma_engine.VALID_TECHNIQUES and "T1685" in sigma_engine.VALID_TECHNIQUES:
            self.assertIn("attack.t1685", normalized)
            self.assertNotIn("attack.t1562.001", normalized)
            q = sigma_engine.analyze_rule_quality(normalized)
            self.assertTrue(q["schema_valid"])
            self.assertEqual(q["warnings"], [])

    def test_build_attack_coverage_data_and_navigator_export(self) -> None:
        entries = [
            {
                "rule_uid": "lib:r1",
                "title": "Diagnostic Discovery",
                "rule_slug": "diag_disc",
                "mitre_technique": "T1046 - Network Service Discovery",
                "kill_chain_phase": "Discovery",
                "sigma_rule_yaml": GOOD_RULE_YAML,
                "source": "Library (demo)",
                "status": "Production",
            }
        ]
        cov = sigma_engine.build_attack_coverage_data(entries)
        self.assertEqual(cov["covered_techniques_count"], 1)
        self.assertEqual(cov["covered_tactics"], 1)
        self.assertEqual(cov["mapped_rules_count"], 1)
        self.assertGreater(len(cov["blind_spot_tactics"]), 0)
        self.assertEqual(cov["heatmap_cells"][0]["Technique ID"], "T1046")

        nav = json.loads(sigma_engine.build_navigator_layer_from_entries(entries, layer_name="Test Scope"))
        self.assertEqual(nav["versions"]["layer"], "4.5")
        self.assertEqual(nav["techniques"][0]["techniqueID"], "T1046")

    def test_analyze_telemetry_readiness_and_markdown_export(self) -> None:
        sec_rule = """title: Synthetic Security Log Check
id: 66666666-7777-8888-9999-000000000000
status: experimental
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID:
            - 4688
            - 4698
    condition: selection
level: medium
"""
        entries = [
            {"title": "Proc Rule", "sigma_rule_yaml": GOOD_RULE_YAML, "status": "Production"},
            {"title": "Sec Rule", "sigma_rule_yaml": sec_rule, "status": "Draft"},
        ]
        readiness = sigma_engine.analyze_telemetry_readiness(entries)
        self.assertEqual(readiness["total_rules"], 2)
        self.assertEqual(readiness["unique_logsources"], 2)
        self.assertTrue(readiness["sysmon_recommended"])
        self.assertEqual(readiness["explicit_event_ids"], [4688, 4698])

        md = sigma_engine.format_telemetry_readiness_markdown(readiness, "Rule library (All)")
        self.assertIn("windows / process_creation", md)
        self.assertIn("4688, 4698", md)

    def test_transcribe_cti_images_sends_multimodal_parts(self) -> None:
        # Empty input validation returns cleanly without hitting Vertex AI
        empty_txt, empty_msg = sigma_engine.transcribe_cti_images([])
        self.assertIsNone(empty_txt)
        self.assertIn("at least one", empty_msg.lower())

        fake_client = MagicMock()
        fake_resp = MagicMock()
        fake_resp.text = "### Screenshot: terminal_shot.png\n`diag_tool.exe --scan-subnet 10.20.30.0/24`"
        fake_client.models.generate_content.return_value = fake_resp

        png_bytes = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
        with patch("sigma_engine.get_genai_client", return_value=fake_client):
            text, status = sigma_engine.transcribe_cti_images(
                [("terminal_shot.png", png_bytes, "image/png")],
                model_name="gemini-3.1-pro-preview",
                context_hint="Synthetic report figure",
            )

        self.assertEqual(status, "OK")
        self.assertIn("diag_tool.exe --scan-subnet", text or "")
        fake_client.models.generate_content.assert_called_once()
        _, call_kwargs = fake_client.models.generate_content.call_args
        self.assertEqual(call_kwargs["model"], "gemini-3.1-pro-preview")
        contents = call_kwargs["contents"]
        # Contains system/instruction text, image label text, and binary Part
        part_items = [c for c in contents if hasattr(c, "inline_data") and c.inline_data is not None]
        self.assertEqual(len(part_items), 1)
        self.assertEqual(part_items[0].inline_data.mime_type, "image/png")
        self.assertEqual(part_items[0].inline_data.data, png_bytes)


if __name__ == "__main__":
    unittest.main()
