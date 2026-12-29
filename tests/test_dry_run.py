"""Tests for deterministic pySigma AST evaluation, ECS/XML parsing, and regression fixtures."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import dry_run
import sigma_engine

SYNTHETIC_NET_RULE = """title: Synthetic Diagnostic Network Activity
id: 11111111-2222-3333-4444-555555555555
status: experimental
description: Benign synthetic rule testing wildcard, CIDR, and exclusion matching.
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
    filter_main:
        User: 'NT AUTHORITY\\SYSTEM'
    condition: selection and not filter_main
falsepositives:
    - Authorized system service checks
level: low
"""

SYNTHETIC_FIELDREF_RULE = """title: Synthetic Self-Spawning Process Check
id: 22222222-3333-4444-5555-666666666666
status: experimental
description: Benign synthetic rule verifying Sigma fieldref evaluation.
date: 2026-12-09
tags:
    - attack.execution
    - attack.t1059
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|fieldref: ParentImage
        CommandLine|exists: true
    condition: selection
falsepositives:
    - Multi-process worker pools
level: low
"""

WINDOWS_EVENT_XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" />
    <EventID>3</EventID>
    <Computer>WORKSTATION-01</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\\Tools\\diag_tool.exe</Data>
    <Data Name="DestinationIp">10.20.9.14</Data>
    <Data Name="User">CORP\\analyst</Data>
  </EventData>
</Event>"""


class TestDryRun(unittest.TestCase):
    def test_wildcard_cidr_and_filter_exclusion(self) -> None:
        raw = json.dumps(
            [
                {"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.5.42", "User": "CORP\\analyst"},
                {"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.5.42", "User": "NT AUTHORITY\\SYSTEM"},
                {"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "192.168.1.10", "User": "CORP\\analyst"},
            ]
        )
        events, msg = dry_run.parse_log_input(raw)
        self.assertEqual(msg, "OK")
        assert events is not None
        results, eval_msg = dry_run.evaluate_sigma_events(SYNTHETIC_NET_RULE, events)
        self.assertEqual(eval_msg, "OK")
        assert results is not None
        self.assertTrue(results[0]["matched"])
        self.assertFalse(results[1]["matched"])
        self.assertFalse(results[2]["matched"])

    def test_ecs_field_normalization(self) -> None:
        ecs_event = json.dumps(
            {
                "process": {"executable": "C:\\Tools\\diag_tool.exe"},
                "destination": {"ip": "10.20.1.99"},
                "user": {"name": "CORP\\analyst"},
            }
        )
        events, msg = dry_run.parse_log_input(ecs_event, normalize_ecs=True)
        self.assertEqual(msg, "OK")
        assert events is not None
        results, _ = dry_run.evaluate_sigma_events(SYNTHETIC_NET_RULE, events)
        assert results is not None
        self.assertTrue(results[0]["matched"])

    def test_windows_event_viewer_xml_parsing_and_matching(self) -> None:
        events, msg = dry_run.parse_log_input(WINDOWS_EVENT_XML)
        self.assertEqual(msg, "OK")
        assert events is not None
        self.assertEqual(events[0]["EventID"], 3)
        results, _ = dry_run.evaluate_sigma_events(SYNTHETIC_NET_RULE, events)
        assert results is not None
        self.assertTrue(results[0]["matched"])

    def test_fieldref_and_exists_modifiers(self) -> None:
        events = [
            {"Image": "C:\\App\\worker.exe", "ParentImage": "C:\\App\\worker.exe", "CommandLine": "worker.exe --child"},
            {"Image": "C:\\App\\worker.exe", "ParentImage": "C:\\App\\launcher.exe", "CommandLine": "worker.exe"},
            {"Image": "C:\\App\\worker.exe", "ParentImage": "C:\\App\\worker.exe"},
        ]
        results, msg = dry_run.evaluate_sigma_events(SYNTHETIC_FIELDREF_RULE, events)
        self.assertEqual(msg, "OK")
        assert results is not None
        self.assertTrue(results[0]["matched"])
        self.assertFalse(results[1]["matched"])
        self.assertFalse(results[2]["matched"])

    def test_regression_fixture_save_load_and_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            attack = [{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.5.42", "User": "CORP\\analyst"}]
            benign = [{"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.5.42", "User": "NT AUTHORITY\\SYSTEM"}]
            dry_run.save_rule_fixture("demo_campaign", "diag_rule", attack, benign, output_root=root)

            loaded = dry_run.load_rule_fixture("demo_campaign", "diag_rule", output_root=root)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            report = dry_run.run_rule_regression_tests(SYNTHETIC_NET_RULE, loaded)
            self.assertTrue(report["passed"])
            self.assertEqual(report["attack_passed"], 1)
            self.assertEqual(report["benign_passed"], 1)

    def test_evaluate_package_events_across_multiple_rules(self) -> None:
        pkg = sigma_engine.DetectionPackage(
            campaign_slug="batch_test_campaign",
            campaign_summary="Batch test summary.",
            rules=[
                sigma_engine.SigmaRuleItem(
                    rule_slug="net_rule",
                    kill_chain_phase="Discovery",
                    mitre_technique="T1046",
                    hunt_hypothesis="Net check",
                    required_telemetry=["Sysmon 3"],
                    false_positives=["None"],
                    sigma_rule_yaml=SYNTHETIC_NET_RULE,
                ),
                sigma_engine.SigmaRuleItem(
                    rule_slug="fieldref_rule",
                    kill_chain_phase="Execution",
                    mitre_technique="T1059",
                    hunt_hypothesis="Fieldref check",
                    required_telemetry=["Sysmon 1"],
                    false_positives=["None"],
                    sigma_rule_yaml=SYNTHETIC_FIELDREF_RULE,
                ),
            ],
        )
        events = [
            {"Image": "C:\\Tools\\diag_tool.exe", "DestinationIp": "10.20.5.42", "User": "CORP\\analyst"},
            {"Image": "C:\\App\\worker.exe", "ParentImage": "C:\\App\\worker.exe", "CommandLine": "worker.exe"},
        ]
        summary = dry_run.evaluate_package_events(pkg, events)
        self.assertEqual(len(summary), 2)
        self.assertEqual(summary[0]["matched_indices"], [1])
        self.assertEqual(summary[1]["matched_indices"], [2])

    def test_evtx_event_id_filter_header_validation_and_parser_routing(self) -> None:
        from unittest.mock import patch

        self.assertEqual(dry_run.parse_event_id_filter("1, 3; 4688 1 bad"), [1, 3, 4688])

        bad_ev, bad_msg = dry_run.parse_evtx_bytes(b"not-an-evtx-file")
        self.assertIsNone(bad_ev)
        self.assertIn("Invalid `.evtx` header", bad_msg)

        # Valid ElfFile header routes cleanly through parser backend (Windows wevtutil OR Linux python-evtx)
        fake_evtx = b"ElfFile\x00" + b"\x00" * 64
        parsed_sample, _ = dry_run.parse_windows_xml_events(WINDOWS_EVENT_XML)
        assert parsed_sample is not None
        with (
            patch("dry_run._parse_evtx_with_wevtutil", return_value=(parsed_sample, "Parsed 1 event(s) via wevtutil.")),
            patch("dry_run._parse_evtx_with_python_evtx", return_value=(parsed_sample, "Parsed 1 event(s) via python-evtx.")),
        ):
            events, msg = dry_run.parse_evtx_bytes(fake_evtx, max_events=50, event_ids=[3])
            self.assertIsNotNone(events)
            self.assertIn("1 event", msg)
            assert events is not None
            results, _ = dry_run.evaluate_sigma_events(SYNTHETIC_NET_RULE, events)
            assert results is not None
            self.assertTrue(results[0]["matched"])


if __name__ == "__main__":
    unittest.main()
