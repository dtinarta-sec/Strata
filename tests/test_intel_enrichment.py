"""Unit tests for intel_enrichment.py (IOC extraction, CISA KEV, VirusTotal v3, Abuse.ch, caching)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import intel_enrichment


def _mock_response(status_code: int, payload: dict) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload
    resp.raise_for_status.return_value = None
    return resp


class TestIntelEnrichment(unittest.TestCase):
    def test_extract_iocs_refangs_and_filters_noise(self) -> None:
        sample = (
            "Advisory mentions CVE-2025-55182 and cve-2023-22527.\n"
            "Payload hash: " + ("a" * 64) + " and md5: " + ("b" * 32) + "\n"
            "Defanged C2: hxxps://cdn[.]example-c2[.]org/stage and 45.33.32.156 (internal 10.0.0.5).\n"
            "Benign file names like rundll32.exe and config.yml should not be domains.\n"
        )
        iocs = intel_enrichment.extract_iocs(sample)
        self.assertEqual(iocs["cves"], ["CVE-2023-22527", "CVE-2025-55182"])
        self.assertEqual(iocs["sha256"], ["a" * 64])
        self.assertEqual(iocs["md5"], ["b" * 32])
        self.assertEqual(iocs["sha1"], [])
        self.assertEqual(iocs["ipv4"], ["45.33.32.156"])
        self.assertIn("cdn.example-c2.org", iocs["domains"])
        self.assertNotIn("rundll32.exe", iocs["domains"])
        self.assertNotIn("config.yml", iocs["domains"])
        self.assertEqual(iocs["urls"], ["https://cdn.example-c2.org/stage"])

    def test_classify_indicator(self) -> None:
        self.assertEqual(intel_enrichment.classify_indicator("CVE-2025-55182"), "cve")
        self.assertEqual(intel_enrichment.classify_indicator("a" * 64), "sha256")
        self.assertEqual(intel_enrichment.classify_indicator("b" * 40), "sha1")
        self.assertEqual(intel_enrichment.classify_indicator("c" * 32), "md5")
        self.assertEqual(intel_enrichment.classify_indicator("198.51.100.10"), "ipv4")
        self.assertEqual(intel_enrichment.classify_indicator("hxxps://bad[.]example[.]net/a"), "url")
        self.assertEqual(intel_enrichment.classify_indicator("bad[.]example[.]net"), "domain")

    def test_lookup_cisa_kev_and_caching(self) -> None:
        kev_payload = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2023-22527",
                    "vendorProject": "Atlassian",
                    "product": "Confluence",
                    "vulnerabilityName": "Template Injection RCE",
                    "dateAdded": "2024-01-24",
                    "dueDate": "2024-02-14",
                    "knownRansomwareCampaignUse": "Known",
                }
            ]
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir)
            with patch("intel_enrichment.requests.get", return_value=_mock_response(200, kev_payload)) as mock_get:
                res1, status1 = intel_enrichment.lookup_cisa_kev(
                    ["CVE-2023-22527", "CVE-2099-00001"], cache_root=cache_dir
                )
                self.assertEqual(status1, "OK")
                self.assertTrue(res1[0]["in_kev"])
                self.assertEqual(res1[0]["vendor"], "Atlassian")
                self.assertFalse(res1[1]["in_kev"])
                self.assertEqual(mock_get.call_count, 1)

                # Second call hits disk cache without HTTP call
                res2, status2 = intel_enrichment.lookup_cisa_kev(["CVE-2023-22527"], cache_root=cache_dir)
                self.assertIn("cached", status2)
                self.assertTrue(res2[0]["in_kev"])
                self.assertEqual(mock_get.call_count, 1)

    def test_lookup_virustotal_normalization_and_cache(self) -> None:
        sample_hash = "d" * 64
        vt_file_resp = {
            "data": {
                "attributes": {
                    "sha256": sample_hash,
                    "type_description": "Win32 EXE",
                    "size": 40960,
                    "last_analysis_stats": {"malicious": 48, "suspicious": 2, "harmless": 0, "undetected": 20},
                    "last_analysis_results": {
                        "ZVendor": {"category": "undetected", "result": None},
                        "AlphaAV": {"category": "malicious", "result": "Trojan.Generic"},
                    },
                    "signature_info": {"original name": "diag_tool.exe", "signers": "Unsigned"},
                    "popular_threat_classification": {"suggested_threat_label": "trojan.sample/test"},
                    "names": ["update.exe"],
                    "tags": ["peexe"],
                }
            }
        }
        vt_beh_resp = {
            "data": {
                "command_executions": ["diag_tool.exe --scan"],
                "processes_created": ["C:\\Tools\\diag_tool.exe"],
                "dns_lookups": [{"hostname": "api.example.net"}],
            }
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir)
            with (
                patch("intel_enrichment.get_vt_api_key", return_value="test-vt-key"),
                patch(
                    "intel_enrichment.requests.get",
                    side_effect=[_mock_response(200, vt_file_resp), _mock_response(200, vt_beh_resp)],
                ) as mock_get,
            ):
                vt1 = intel_enrichment.lookup_virustotal(sample_hash, cache_root=cache_dir)
                self.assertTrue(vt1["found"])
                self.assertEqual(vt1["verdict"], "Malicious")
                self.assertEqual(vt1["malicious"], 48)
                self.assertEqual(vt1["vendor_results"][0]["Vendor"], "AlphaAV")
                self.assertEqual(vt1["pe_info"]["OriginalFileName"], "diag_tool.exe")
                self.assertIn("diag_tool.exe --scan", vt1["behavior"]["command_executions"])
                self.assertFalse(vt1["cached"])
                self.assertEqual(mock_get.call_count, 2)

                vt2 = intel_enrichment.lookup_virustotal(sample_hash, cache_root=cache_dir)
                self.assertTrue(vt2["cached"])
                self.assertEqual(mock_get.call_count, 2)

    def test_lookup_abusech_malwarebazaar_and_prompt_formatting(self) -> None:
        sample_hash = "e" * 64
        mb_resp = {
            "query_status": "ok",
            "data": [
                {
                    "signature": "DemoLoader",
                    "file_name": "loader.exe",
                    "file_type_mime": "application/x-dosexec",
                    "delivery_method": "email_attachment",
                    "first_seen": "2026-12-01 10:00:00",
                    "tags": ["exe", "DemoLoader"],
                    "yara_rules": [{"rule_name": "win_demoloader"}],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir)
            with (
                patch("intel_enrichment.get_abusech_api_key", return_value="test-abuse-key"),
                patch("intel_enrichment.requests.post", return_value=_mock_response(200, mb_resp)),
            ):
                res = intel_enrichment.lookup_abusech(sample_hash, cache_root=cache_dir)
                self.assertTrue(res["found"])
                self.assertEqual(res["source"], "MalwareBazaar")
                self.assertEqual(res["signature"], "DemoLoader")

                prompt_text = intel_enrichment.format_enrichment_for_prompt(abuse_data=res)
                self.assertIn("DemoLoader", prompt_text)

    def test_batch_enrich_respects_vt_cap_and_caches(self) -> None:
        h1, h2 = "a" * 64, "b" * 64
        text = f"CVE-2023-22527 seen with hashes {h1} and {h2}."
        kev_payload = {
            "vulnerabilities": [
                {
                    "cveID": "CVE-2023-22527",
                    "vendorProject": "Atlassian",
                    "product": "Confluence",
                    "vulnerabilityName": "RCE",
                    "dateAdded": "2024-01-24",
                    "dueDate": "2024-02-14",
                    "knownRansomwareCampaignUse": "Known",
                }
            ]
        }
        vt_resp = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 12, "suspicious": 0, "harmless": 0, "undetected": 50},
                    "last_analysis_results": {},
                    "signature_info": {"original name": "tool.exe"},
                }
            }
        }
        mb_not_found = {"query_status": "hash_not_found"}

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir)
            with (
                patch("intel_enrichment.get_vt_api_key", return_value="vt-key"),
                patch("intel_enrichment.get_abusech_api_key", return_value="ab-key"),
                patch(
                    "intel_enrichment.requests.get",
                    side_effect=[_mock_response(200, kev_payload), _mock_response(200, vt_resp)],
                ),
                patch("intel_enrichment.requests.post", return_value=_mock_response(200, mb_not_found)),
            ):
                batch = intel_enrichment.batch_enrich_report(text, max_vt_live=1, max_abusech=5, cache_root=cache_dir)
                self.assertEqual(len(batch["cves"]), 1)
                self.assertTrue(batch["cves"][0]["in_kev"])
                self.assertEqual(len(batch["iocs"]), 2)
                self.assertEqual(batch["vt_live_used"], 1)
                self.assertEqual(batch["iocs"][0]["vt_score"], "12/62")
                self.assertEqual(batch["iocs"][1]["vt_score"], "Skipped (VT cap)")

    def test_search_sigmahq_overlap_uses_cached_tree(self) -> None:
        tree_payload = {
            "tree": [
                {"type": "blob", "path": "rules/windows/process_creation/proc_creation_win_rclone_execution.yml"},
                {"type": "blob", "path": "rules/windows/process_creation/proc_creation_win_notepad_clean.yml"},
            ]
        }
        yaml_text = "logsource:\n  category: process_creation\ndetection:\n  sel:\n    Image|endswith: '\\rclone.exe'\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir)
            with patch("intel_enrichment.requests.get", return_value=_mock_response(200, tree_payload)) as mock_get:
                matches, status = intel_enrichment.search_sigmahq_overlap(
                    "rclone_cloud_exfiltration",
                    "T1567.002 - Exfiltration to Cloud Storage",
                    yaml_text,
                    cache_root=cache_dir,
                )
                self.assertEqual(status, "OK")
                self.assertEqual(len(matches), 1)
                self.assertIn("rclone", matches[0]["rule_file"])
                self.assertEqual(mock_get.call_count, 1)

                # Cached on second call
                matches2, status2 = intel_enrichment.search_sigmahq_overlap(
                    "rclone_cloud_exfiltration", "T1567.002", yaml_text, cache_root=cache_dir
                )
                self.assertIn("cached", status2)
                self.assertEqual(len(matches2), 1)
                self.assertEqual(mock_get.call_count, 1)

    def test_generate_ioc_hunt_queries_across_all_siem_formats(self) -> None:
        iocs = {
            "sha256": ["a" * 64],
            "ipv4": ["45.33.32.156"],
            "domains": ["cdn.example-test.org"],
            "urls": ["https://cdn.example-test.org/stage"],
        }
        for fmt in intel_enrichment.IOC_HUNT_FORMATS:
            queries = intel_enrichment.generate_ioc_hunt_queries(iocs, siem_format=fmt)
            self.assertIn("File Hashes", queries)
            self.assertIn("IPv4 Addresses", queries)
            self.assertIn("Domains / DNS", queries)
            self.assertIn("URLs", queries)
            self.assertIn("Combined Hunt", queries)
            self.assertIn("45.33.32.156", queries["IPv4 Addresses"])

        # Enriched list converter groups indicators properly
        grouped = intel_enrichment.extract_iocs_from_enriched_list(
            [
                {"indicator": "a" * 64, "ioc_type": "sha256"},
                {"indicator": "45.33.32.156", "ioc_type": "ipv4"},
            ]
        )
        self.assertEqual(grouped["sha256"], ["a" * 64])
        self.assertEqual(grouped["ipv4"], ["45.33.32.156"])

    def test_fetch_atomic_red_team_tests_with_v20_fallback_and_cache(self) -> None:
        synthetic_atomic_yaml = (
            "attack_technique: T1562.001\n"
            "display_name: Impair Defenses Test\n"
            "atomic_tests:\n"
            "  - name: Synthetic Policy Check\n"
            "    auto_generated_guid: 11111111-2222-3333-4444-555555555555\n"
            "    description: Benign synthetic simulation metadata for unit test.\n"
            "    supported_platforms:\n"
            "      - windows\n"
            "    executor:\n"
            "      name: manual\n"
            "      elevation_required: true\n"
        )
        resp_404 = MagicMock()
        resp_404.status_code = 404
        resp_200 = MagicMock()
        resp_200.status_code = 200
        resp_200.text = synthetic_atomic_yaml
        resp_200.raise_for_status.return_value = None

        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = Path(tmpdir)
            with patch("intel_enrichment.requests.get", side_effect=[resp_404, resp_200]) as mock_get:
                tests1, status1 = intel_enrichment.fetch_atomic_red_team_tests(
                    "T1685 - Disable or Modify Tools", cache_root=cache_dir
                )
                self.assertEqual(len(tests1), 1)
                self.assertEqual(tests1[0]["technique_id"], "T1562.001")
                self.assertEqual(tests1[0]["name"], "Synthetic Policy Check")
                self.assertTrue(tests1[0]["elevation_required"])
                self.assertIn("T1562.001", status1)
                self.assertEqual(mock_get.call_count, 2)

                # Second call uses 24h cache without network call
                tests2, status2 = intel_enrichment.fetch_atomic_red_team_tests(
                    "T1685 - Disable or Modify Tools", cache_root=cache_dir
                )
                self.assertIn("cached", status2)
                self.assertEqual(len(tests2), 1)
                self.assertEqual(mock_get.call_count, 2)


if __name__ == "__main__":
    unittest.main()
