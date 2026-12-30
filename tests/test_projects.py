"""Unit tests for projects.py (project creation, multi-source CTI, IOC pooling, prompt composition, Smart Append)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import projects
import sigma_engine

SYNTHETIC_YAML_1 = """title: Synthetic Project Rule One
id: 11111111-1111-1111-1111-111111111111
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\\diag_one.exe'
    condition: selection
level: medium
"""

SYNTHETIC_YAML_2 = """title: Synthetic Project Rule Two
id: 22222222-2222-2222-2222-222222222222
status: experimental
logsource:
    category: network_connection
    product: windows
detection:
    selection:
        DestinationIp|cidr: '10.20.0.0/16'
    condition: selection
level: high
"""


class TestProjects(unittest.TestCase):
    def test_create_multi_source_pool_iocs_and_compose_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            proj = projects.create_project("Gentlemen Ransomware Hunt", "Multi-report sprint", output_root=root)
            self.assertEqual(proj.campaign_slug, "gentlemen_ransomware_hunt")
            self.assertEqual(projects.get_project_display_name(proj), "Gentlemen Ransomware Hunt")
            self.assertTrue((root / "gentlemen_ransomware_hunt" / "package.json").exists())

            s1 = projects.add_project_source(
                proj,
                title="DFIR Blog",
                source_type="url",
                content=f"Observed CVE-2025-55182 and hash {'a' * 64} talking to 45.33.32.156.",
                output_root=root,
            )
            s2 = projects.add_project_source(
                proj,
                title="CISA Advisory",
                source_type="pdf",
                content=f"Confirmed CVE-2025-55182 and domain c2[.]example-test[.]org with {'a' * 64}.",
                output_root=root,
            )
            self.assertEqual(len(proj.sources), 2)

            # Pooled IOCs deduplicate across sources and track provenance
            pooled = projects.pool_project_iocs(proj)
            self.assertEqual(pooled["buckets"]["cves"], ["CVE-2025-55182"])
            self.assertEqual(pooled["buckets"]["sha256"], ["a" * 64])
            self.assertIn("DFIR Blog", pooled["provenance"]["a" * 64])
            self.assertIn("CISA Advisory", pooled["provenance"]["a" * 64])
            self.assertIn("c2.example-test.org", pooled["buckets"]["domains"])

            # Unchecking source 2 excludes it from the composed prompt
            projects.update_project_source(proj, s2.source_id, included=False, output_root=root)
            proj.enriched_cves = [
                {
                    "cve_id": "CVE-2025-55182",
                    "in_kev": True,
                    "vendor": "Demo",
                    "product": "App",
                    "name": "RCE",
                    "ransomware_use": "Known",
                }
            ]
            proj.include_intel_in_prompt = True
            prompt, inc_cnt = projects.compose_project_cti_prompt(proj)
            self.assertEqual(inc_cnt, 1)
            self.assertIn("DFIR Blog", prompt)
            self.assertNotIn("CISA Advisory", prompt)
            self.assertIn("CISA KEV Exploited CVE: CVE-2025-55182", prompt)

            # Removing source 1 persists cleanly
            projects.remove_project_source(proj, s1.source_id, output_root=root)
            self.assertEqual(len(proj.sources), 1)

    def test_smart_append_merges_and_deduplicates_slugs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            proj = projects.create_project("Smart Append Test", output_root=root)
            r1 = sigma_engine.SigmaRuleItem(
                rule_slug="diag_exec",
                kill_chain_phase="Execution",
                mitre_technique="T1059",
                hunt_hypothesis="First rule.",
                required_telemetry=["Sysmon 1"],
                false_positives=["Admin"],
                sigma_rule_yaml=SYNTHETIC_YAML_1,
            )
            r2 = sigma_engine.SigmaRuleItem(
                rule_slug="diag_exec",  # Deliberate slug collision to verify dedup
                kill_chain_phase="Discovery",
                mitre_technique="T1046",
                hunt_hypothesis="Second rule.",
                required_telemetry=["Sysmon 3"],
                false_positives=["Admin"],
                sigma_rule_yaml=SYNTHETIC_YAML_2,
            )
            gen1 = sigma_engine.DetectionPackage(campaign_slug="tmp", campaign_summary="Run 1", rules=[r1])
            gen2 = sigma_engine.DetectionPackage(campaign_slug="tmp", campaign_summary="Run 2", rules=[r2])

            proj, added1 = projects.merge_generated_rules_into_project(proj, gen1, mode="replace", output_root=root)
            self.assertEqual(added1, 1)
            self.assertEqual(len(proj.rules), 1)

            proj, added2 = projects.merge_generated_rules_into_project(proj, gen2, mode="append", output_root=root)
            self.assertEqual(added2, 1)
            self.assertEqual([r.rule_slug for r in proj.rules], ["diag_exec", "diag_exec_2"])


if __name__ == "__main__":
    unittest.main()
