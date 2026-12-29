"""Unit tests for rule_library.py (promotion, duplicate detection, import, filtering, bulk tests, exports)."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from io import BytesIO
from pathlib import Path

import dry_run
import rule_library
import sigma_engine

SYNTHETIC_RULE_A = """title: Synthetic Diagnostic Network Probe
id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee
status: experimental
description: Detects diagnostic tool subnet probing.
date: 2026-12-09
tags:
    - attack.discovery
    - attack.t1046
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        Image|endswith: '\\diag_tool.exe'
        DestinationIp|cidr: '10.20.0.0/16'
    condition: selection
falsepositives:
    - Authorized system probes
level: high
"""

SYNTHETIC_RULE_B = """title: Synthetic Config Exporter Check
id: 12345678-1234-5678-1234-567812345678
status: experimental
description: Detects unexpected config export utility usage.
date: 2026-12-09
tags:
    - attack.exfiltration
    - attack.t1567.002
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\cfg_export.exe'
        CommandLine|contains: '--upload'
    condition: selection
falsepositives:
    - Authorized backups
level: medium
"""


class TestRuleLibrary(unittest.TestCase):
    def test_promote_duplicate_detection_fixture_copy_and_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            out_root = root / "output"
            lib_root = out_root / "rule_library"

            # Save a campaign regression fixture first
            dry_run.save_rule_fixture(
                "demo_camp",
                "diag_probe",
                attack_events=[{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.1.5"}],
                benign_events=[{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "192.168.1.5"}],
                output_root=out_root,
            )

            item = sigma_engine.SigmaRuleItem(
                rule_slug="diag_probe",
                kill_chain_phase="Discovery",
                mitre_technique="T1046 - Network Service Discovery",
                hunt_hypothesis="Hunt for diagnostic probing.",
                required_telemetry=["Sysmon Event ID 3"],
                false_positives=["Admin checks"],
                sigma_rule_yaml=SYNTHETIC_RULE_A,
            )

            saved = rule_library.promote_pack_rule_to_library(
                rule=item,
                source_campaign="demo_camp",
                status="Tested",
                custom_tags=["windows", "network"],
                notes="Verified in lab",
                library_root=lib_root,
                output_root=out_root,
            )
            self.assertEqual(saved.library_id, "diag_probe")
            self.assertEqual(saved.status, "Tested")
            self.assertEqual(saved.source_campaign, "demo_camp")
            self.assertTrue((lib_root / "rules" / "diag_probe.yml").exists())

            # Campaign fixture was copied automatically
            copied_fix = rule_library.load_library_fixture("diag_probe", library_root=lib_root)
            self.assertIsNotNone(copied_fix)

            # Duplicate check finds it by slug or UUID
            dup = rule_library.find_duplicate_rule("diag_probe", SYNTHETIC_RULE_A, library_root=lib_root)
            self.assertIsNotNone(dup)
            assert dup is not None
            self.assertEqual(dup.library_id, "diag_probe")

            # Update existing merges tags and updates status
            updated = rule_library.promote_pack_rule_to_library(
                rule=item,
                source_campaign="demo_camp",
                status="Production",
                custom_tags=["prod"],
                notes="Deployed to Elastic",
                mode="update",
                target_library_id=dup.library_id,
                library_root=lib_root,
                output_root=out_root,
            )
            self.assertEqual(updated.status, "Production")
            self.assertEqual(set(updated.custom_tags), {"windows", "network", "prod"})
            self.assertEqual(len(rule_library.load_library(lib_root)), 1)

            # Save as new copy creates unique library_id
            copy_rule = rule_library.promote_pack_rule_to_library(
                rule=item,
                source_campaign="demo_camp",
                mode="copy",
                library_root=lib_root,
                output_root=out_root,
            )
            self.assertEqual(copy_rule.library_id, "diag_probe_2")
            self.assertEqual(len(rule_library.load_library(lib_root)), 2)

    def test_import_filter_bulk_regression_and_exports(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lib_root = Path(tmpdir) / "rule_library"

            # Invalid YAML rejected
            bad, err = rule_library.import_yaml_to_library("not: [valid", library_root=lib_root)
            self.assertIsNone(bad)
            self.assertIn("sigma check", err)

            r1, msg1 = rule_library.import_yaml_to_library(
                SYNTHETIC_RULE_A,
                status="Production",
                custom_tags=["windows", "network"],
                notes="Core probe rule",
                library_root=lib_root,
            )
            self.assertEqual(msg1, "OK")
            assert r1 is not None

            r2, msg2 = rule_library.import_yaml_to_library(
                SYNTHETIC_RULE_B,
                status="Draft",
                custom_tags=["cloud"],
                notes="Watch for backups",
                library_root=lib_root,
            )
            self.assertEqual(msg2, "OK")
            assert r2 is not None

            all_rules = rule_library.load_library(lib_root)
            self.assertEqual(len(all_rules), 2)

            # Multi-criteria filtering
            prod_only = rule_library.filter_library_rules(all_rules, statuses=["Production"])
            self.assertEqual([r.library_id for r in prod_only], [r1.library_id])

            cloud_only = rule_library.filter_library_rules(all_rules, tags=["cloud"])
            self.assertEqual([r.library_id for r in cloud_only], [r2.library_id])

            search_hit = rule_library.filter_library_rules(all_rules, query="backups")
            self.assertEqual([r.library_id for r in search_hit], [r2.library_id])

            # Bulk local regression check (r1 has passing fixture, r2 has no fixture)
            rule_library.save_library_fixture(
                r1.library_id,
                attack_events=[{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.9.9"}],
                benign_events=[{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "192.168.1.9"}],
                library_root=lib_root,
            )
            bulk = rule_library.run_all_library_regression_tests(all_rules, library_root=lib_root)
            self.assertEqual(bulk["passed"], 1)
            self.assertEqual(bulk["failed"], 0)
            self.assertEqual(bulk["no_fixture"], 1)

            # Filtered Navigator JSON & ZIP bundle
            nav = json.loads(rule_library.build_library_navigator_layer(all_rules))
            self.assertEqual(nav["versions"]["layer"], "4.5")
            tech_ids = {t["techniqueID"] for t in nav["techniques"]}
            self.assertEqual(tech_ids, {"T1046", "T1567.002"})

            zip_bytes = rule_library.build_library_zip_bundle(prod_only, "lucene", "ecs_windows")
            with zipfile.ZipFile(BytesIO(zip_bytes), "r") as zf:
                names = set(zf.namelist())
                self.assertIn(f"rules/{r1.library_id}.yml", names)
                self.assertIn("library_export_report.md", names)
                self.assertIn("strata_library_navigator_layer.json", names)

            # Delete cleans up rule and fixture
            rule_library.delete_library_rule(r1.library_id, library_root=lib_root)
            self.assertEqual(len(rule_library.load_library(lib_root)), 1)
            self.assertIsNone(rule_library.load_library_fixture(r1.library_id, library_root=lib_root))

    def test_saved_tags_registry_persists_across_edits_and_deletions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lib_root = Path(tmpdir) / "rule_library"
            r1, msg = rule_library.import_yaml_to_library(
                SYNTHETIC_RULE_A,
                status="Draft",
                custom_tags=["Windows", "My Custom Tag", "elk_ready"],
                library_root=lib_root,
            )
            self.assertEqual(msg, "OK")
            assert r1 is not None

            saved_tags = rule_library.load_saved_tags(lib_root)
            self.assertEqual(saved_tags, ["elk_ready", "my-custom-tag", "windows"])

            # Removing tags from the rule or deleting the rule still keeps previously created tags for autocomplete
            rule_library.update_library_rule(r1.model_copy(update={"custom_tags": ["prod-only"]}), lib_root)
            rule_library.delete_library_rule(r1.library_id, lib_root)
            self.assertEqual(
                rule_library.load_saved_tags(lib_root),
                ["elk_ready", "my-custom-tag", "prod-only", "windows"],
            )

    def test_revision_history_restore_and_bulk_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lib_root = Path(tmpdir) / "rule_library"
            r1, _ = rule_library.import_yaml_to_library(
                SYNTHETIC_RULE_A,
                status="Draft",
                custom_tags=["windows"],
                library_root=lib_root,
            )
            r2, _ = rule_library.import_yaml_to_library(
                SYNTHETIC_RULE_B,
                status="Draft",
                custom_tags=["windows", "old-tag"],
                library_root=lib_root,
            )
            assert r1 is not None and r2 is not None

            # Editing YAML records a revision snapshot automatically
            edited_yaml = SYNTHETIC_RULE_A.replace("level: high", "level: critical")
            updated = rule_library.update_library_rule(
                r1.model_copy(update={"sigma_rule_yaml": edited_yaml}),
                library_root=lib_root,
                revision_reason="Manual severity bump",
            )
            self.assertEqual(len(updated.history), 1)
            self.assertIn("level: high", updated.history[0].sigma_rule_yaml)
            self.assertEqual(updated.history[0].reason, "Manual severity bump")

            # Restoring snapshot #0 restores original YAML and preserves the previous edited version in history
            restored, msg = rule_library.restore_library_rule_revision(r1.library_id, 0, library_root=lib_root)
            self.assertEqual(msg, "OK")
            assert restored is not None
            self.assertIn("level: high", restored.sigma_rule_yaml)
            self.assertEqual(len(restored.history), 2)
            self.assertIn("level: critical", restored.history[0].sigma_rule_yaml)

            # Bulk status + tag add/remove across both rules
            cnt = rule_library.bulk_update_library_rules(
                [r1.library_id, r2.library_id],
                status="Production",
                add_tags=["tier-1"],
                remove_tags=["old-tag"],
                library_root=lib_root,
            )
            self.assertEqual(cnt, 2)
            reloaded = {r.library_id: r for r in rule_library.load_library(lib_root)}
            self.assertEqual(reloaded[r1.library_id].status, "Production")
            self.assertEqual(reloaded[r2.library_id].status, "Production")
            self.assertIn("tier-1", reloaded[r1.library_id].custom_tags)
            self.assertNotIn("old-tag", reloaded[r2.library_id].custom_tags)
            self.assertIn("tier-1", rule_library.load_saved_tags(lib_root))

            # Bulk delete removes both rules and files
            deleted = rule_library.bulk_delete_library_rules([r1.library_id, r2.library_id], library_root=lib_root)
            self.assertEqual(deleted, 2)
            self.assertEqual(rule_library.load_library(lib_root), [])

    def test_git_ci_repo_bundle_structure_and_standalone_regression_runner(self) -> None:
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            lib_root = root / "rule_library"
            r1, _ = rule_library.import_yaml_to_library(
                SYNTHETIC_RULE_A,
                rule_slug="ci_diag_probe",
                status="Production",
                custom_tags=["windows", "prod"],
                library_root=lib_root,
            )
            assert r1 is not None
            rule_library.save_library_fixture(
                r1.library_id,
                attack_events=[{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.9.9"}],
                benign_events=[{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "192.168.1.9"}],
                library_root=lib_root,
            )

            repo_zip = rule_library.build_git_ci_repo_bundle(
                [r1],
                siem_targets=["lucene", "splunk"],
                library_root=lib_root,
                repo_name="demo-detections",
            )
            extract_dir = root / "extracted_repo"
            with zipfile.ZipFile(BytesIO(repo_zip), "r") as zf:
                names = set(zf.namelist())
                self.assertIn(f"rules/{r1.library_id}.yml", names)
                self.assertIn(f"tests/{r1.library_id}.json", names)
                self.assertIn(f"queries/lucene/{r1.library_id}_lucene.txt", names)
                self.assertIn(f"queries/splunk/{r1.library_id}_splunk.txt", names)
                self.assertIn("scripts/run_regression.py", names)
                self.assertIn(".github/workflows/sigma-ci.yml", names)
                self.assertIn("requirements-ci.txt", names)
                self.assertIn("attack_navigator_layer.json", names)
                self.assertIn("README.md", names)
                zf.extractall(extract_dir)

            # Execute the exported standalone CI regression runner directly to prove zero-Strata-dependency execution
            proc = subprocess.run(
                [sys.executable, str(extract_dir / "scripts" / "run_regression.py")],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"Standalone CI runner failed: {proc.stdout}\n{proc.stderr}")
            self.assertIn("[PASS]", proc.stdout)


if __name__ == "__main__":
    unittest.main()
