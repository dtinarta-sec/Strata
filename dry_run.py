"""Deterministic local pySigma AST dry-run log evaluator, normalizers, regression fixtures, and sample log generator."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any

from google.genai import types
from pydantic import BaseModel, Field
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    CompareOperators,
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCasedString,
    SigmaCompareExpression,
    SigmaExists,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

from sigma_engine import (
    DEFAULT_MODEL,
    OUTPUT_ROOT,
    DetectionPackage,
    SigmaRuleItem,
    format_genai_error,
    get_genai_client,
    sanitize_slug,
)

# Common Elastic Common Schema (ECS) -> generic Sigma/Sysmon field mappings.
ECS_TO_SIGMA_MAP: dict[str, str] = {
    "process.executable": "Image",
    "process.command_line": "CommandLine",
    "process.name": "Image",
    "process.pe.original_file_name": "OriginalFileName",
    "process.pe.product": "Product",
    "process.pe.description": "Description",
    "process.pe.company": "Company",
    "process.working_directory": "CurrentDirectory",
    "process.pid": "ProcessId",
    "process.parent.executable": "ParentImage",
    "process.parent.command_line": "ParentCommandLine",
    "process.parent.pid": "ParentProcessId",
    "user.name": "User",
    "file.path": "TargetFilename",
    "file.name": "TargetFilename",
    "destination.ip": "DestinationIp",
    "destination.port": "DestinationPort",
    "destination.domain": "DestinationHostname",
    "source.ip": "SourceIp",
    "source.port": "SourcePort",
    "source.domain": "SourceHostname",
    "dns.question.name": "QueryName",
    "registry.path": "TargetObject",
    "registry.data.strings": "Details",
    "registry.value": "Details",
    "winlog.event_id": "EventID",
    "event.code": "EventID",
    "winlog.channel": "Channel",
    "host.name": "Computer",
    "host.hostname": "Computer",
    "dll.path": "ImageLoaded",
    "service.name": "ServiceName",
}


class SampleLogPair(BaseModel):
    attack_event_json: str = Field(
        description="Realistic JSON log object representing the malicious behavior that SHOULD trigger the Sigma rule"
    )
    benign_event_json: str = Field(
        description="Realistic JSON log object representing normal administrative activity that SHOULD NOT trigger the Sigma rule"
    )


class DryRunFixture(BaseModel):
    attack_events: list[dict[str, Any]] = Field(default_factory=list)
    benign_events: list[dict[str, Any]] = Field(default_factory=list)
    updated_at: str = Field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))


def _flatten_event(event: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested JSON log dictionaries while preserving both dotted and leaf keys."""
    flat: dict[str, Any] = {}
    for k, v in event.items():
        full_key = f"{prefix}.{k}" if prefix else str(k)
        flat[full_key] = v
        if isinstance(v, dict):
            flat.update(_flatten_event(v, full_key))
            for sub_k, sub_v in _flatten_event(v).items():
                flat.setdefault(sub_k, sub_v)
    return flat


def normalize_ecs_event(event: dict[str, Any]) -> dict[str, Any]:
    """Add generic Sigma/Sysmon field aliases for common ECS keys without removing original fields."""
    normalized = dict(event)
    flat = _flatten_event(event)
    flat_lower = {k.lower(): v for k, v in flat.items()}
    for ecs_key, sigma_field in ECS_TO_SIGMA_MAP.items():
        if sigma_field not in normalized and ecs_key in flat_lower and flat_lower[ecs_key] is not None:
            normalized[sigma_field] = flat_lower[ecs_key]
    return normalized


def _strip_xml_ns(tag: str) -> str:
    """Strip an XML namespace prefix like `{http://...}Event` -> `Event`."""
    return tag.rsplit("}", 1)[-1]


def parse_windows_xml_events(raw_xml: str) -> tuple[list[dict[str, Any]] | None, str]:
    """Parse one or more Windows Event Viewer XML `<Event>` records into flat event dicts."""
    stripped = raw_xml.strip()
    wrapped = stripped if stripped.startswith("<Events") else f"<Events>{stripped}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError as exc:
        return None, f"Invalid Windows Event XML: {exc}"

    events: list[dict[str, Any]] = []
    event_nodes = [el for el in root.iter() if _strip_xml_ns(el.tag) == "Event"]
    if not event_nodes:
        return None, "XML parsed, but no `<Event>` elements were found."

    for ev_node in event_nodes:
        record: dict[str, Any] = {}
        for child in ev_node:
            section = _strip_xml_ns(child.tag)
            if section == "System":
                for sys_el in child:
                    sys_tag = _strip_xml_ns(sys_el.tag)
                    if sys_tag == "Provider" and sys_el.attrib.get("Name"):
                        record["Provider_Name"] = sys_el.attrib["Name"]
                    elif sys_tag == "TimeCreated" and sys_el.attrib.get("SystemTime"):
                        record["UtcTime"] = sys_el.attrib["SystemTime"]
                    elif sys_el.text and sys_el.text.strip():
                        val: Any = sys_el.text.strip()
                        if sys_tag == "EventID" and val.isdigit():
                            val = int(val)
                        record[sys_tag] = val
            elif section in {"EventData", "UserData"}:
                for data_el in child.iter():
                    tag_name = _strip_xml_ns(data_el.tag)
                    if tag_name == "Data":
                        field_name = data_el.attrib.get("Name")
                        if field_name:
                            record[field_name] = (data_el.text or "").strip()
                    elif data_el is not child and not list(data_el) and data_el.text and data_el.text.strip():
                        record.setdefault(tag_name, data_el.text.strip())
        if record:
            events.append(record)

    if not events:
        return None, "No fields could be extracted from `<Event>` XML."
    return events, "OK"


def _lookup_event_field(flat_event: dict[str, Any], field_name: str) -> tuple[bool, Any]:
    """Look up a Sigma field in a flattened event using exact match first, then case-insensitive."""
    if field_name in flat_event:
        return True, flat_event[field_name]
    target_lower = field_name.lower()
    for k, v in flat_event.items():
        if k.lower() == target_lower:
            return True, v
    return False, None


def _match_field_reference(event_val: Any, ref_val: Any, ref: SigmaFieldReference) -> bool:
    """Evaluate a `|fieldref` comparison between two event field values."""
    if isinstance(event_val, list):
        return any(_match_field_reference(item, ref_val, ref) for item in event_val)
    if isinstance(ref_val, list):
        return any(_match_field_reference(event_val, item, ref) for item in ref_val)
    if event_val is None or ref_val is None:
        return False

    left = str(event_val)
    right = str(ref_val)
    if not ref.cased:
        left = left.lower()
        right = right.lower()

    if ref.starts_with and ref.ends_with:
        return right in left
    if ref.starts_with:
        return left.startswith(right)
    if ref.ends_with:
        return left.endswith(right)
    return left == right


def _match_sigma_value(event_val: Any, sigma_val: Any) -> bool:
    """Evaluate a single pySigma typed value against an event field value."""
    if isinstance(event_val, list):
        return any(_match_sigma_value(item, sigma_val) for item in event_val)

    if isinstance(sigma_val, SigmaNull):
        return event_val is None

    if event_val is None:
        return False

    if isinstance(sigma_val, SigmaBool):
        if isinstance(event_val, bool):
            return event_val == sigma_val.boolean
        return str(event_val).strip().lower() == str(sigma_val.boolean).lower()

    if isinstance(sigma_val, SigmaCompareExpression):
        try:
            left = float(event_val)
            right = float(sigma_val.number.number)
        except (ValueError, TypeError):
            return False
        op = sigma_val.op
        if op == CompareOperators.LT:
            return left < right
        if op == CompareOperators.LTE:
            return left <= right
        if op == CompareOperators.GT:
            return left > right
        if op == CompareOperators.GTE:
            return left >= right
        return False

    if isinstance(sigma_val, SigmaNumber):
        try:
            return float(event_val) == float(sigma_val.number)
        except (ValueError, TypeError):
            return str(event_val) == str(sigma_val.number)

    if isinstance(sigma_val, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(event_val).strip()) in ipaddress.ip_network(
                str(sigma_val.cidr), strict=False
            )
        except ValueError:
            return False

    if isinstance(sigma_val, SigmaRegularExpression):
        flags = re.DOTALL
        for flag in getattr(sigma_val, "flags", ()):
            py_flag = SigmaRegularExpression.sigma_to_python_flags.get(flag)
            if py_flag is not None:
                flags |= py_flag
        return bool(re.search(str(sigma_val.regexp), str(event_val), flags=flags))

    if isinstance(sigma_val, SigmaString):
        parts = ["^"]
        for part in sigma_val.s:
            if isinstance(part, str):
                parts.append(re.escape(part))
            elif part == SpecialChars.WILDCARD_MULTI:
                parts.append(".*")
            elif part == SpecialChars.WILDCARD_SINGLE:
                parts.append(".")
        parts.append("$")
        flags = re.DOTALL if isinstance(sigma_val, SigmaCasedString) else (re.IGNORECASE | re.DOTALL)
        pattern = re.compile("".join(parts), flags=flags)
        return bool(pattern.match(str(event_val)))

    return str(event_val).lower() == str(sigma_val).lower()


def _eval_ast_node(node: Any, flat_event: dict[str, Any]) -> bool:
    """Recursively evaluate a pySigma condition AST node against a flattened event."""
    if isinstance(node, ConditionAND):
        return all(_eval_ast_node(arg, flat_event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval_ast_node(arg, flat_event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval_ast_node(node.args[0], flat_event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        found, val = _lookup_event_field(flat_event, node.field)
        if isinstance(node.value, SigmaExists):
            return found if node.value.exists else not found
        if isinstance(node.value, SigmaFieldReference):
            if not found:
                return False
            ref_found, ref_val = _lookup_event_field(flat_event, node.value.field)
            if not ref_found:
                return False
            return _match_field_reference(val, ref_val, node.value)
        if not found:
            return isinstance(node.value, SigmaNull)
        return _match_sigma_value(val, node.value)
    if isinstance(node, ConditionValueExpression):
        return any(_match_sigma_value(v, node.value) for v in flat_event.values())
    return False


def parse_log_input(
    raw_text: str,
    normalize_ecs: bool = True,
) -> tuple[list[dict[str, Any]] | None, str]:
    """Parse JSON object, JSON array, JSONL, or Windows Event Viewer XML into event dicts."""
    stripped = raw_text.strip()
    if not stripped:
        return None, "Paste at least one JSON log event or Windows Event XML record first."

    if stripped.startswith("<"):
        events, msg = parse_windows_xml_events(stripped)
        if events is None:
            return None, msg
        return ([normalize_ecs_event(ev) for ev in events] if normalize_ecs else events), "OK"

    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            events = [parsed]
        elif isinstance(parsed, list) and all(isinstance(x, dict) for x in parsed):
            events = parsed
        else:
            return None, "JSON must be an event object `{...}` or a list of event objects `[{...}]`."
        return ([normalize_ecs_event(ev) for ev in events] if normalize_ecs else events), "OK"
    except json.JSONDecodeError:
        events = []
        for line_no, line in enumerate(stripped.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                if not isinstance(obj, dict):
                    return None, f"Line {line_no} is valid JSON, but not an object `{{...}}`."
                events.append(normalize_ecs_event(obj) if normalize_ecs else obj)
            except json.JSONDecodeError as e:
                return None, f"Invalid JSON on line {line_no}: {e.msg}"
        if events:
            return events, "OK"
        return None, "No valid JSON or XML event objects found."


def parse_event_id_filter(raw: str) -> list[int]:
    """Parse comma- or space-separated Windows Event IDs (e.g. '1, 3, 4688') into sorted ints."""
    seen: set[int] = set()
    ids: list[int] = []
    for part in re.split(r"[\s,;]+", raw or ""):
        if part.isdigit():
            val = int(part)
            if val not in seen:
                seen.add(val)
                ids.append(val)
    return ids


def _parse_evtx_with_wevtutil(
    evtx_path: Path,
    max_events: int,
    event_ids: list[int],
    normalize_ecs: bool,
) -> tuple[list[dict[str, Any]] | None, str]:
    wevtutil = shutil.which("wevtutil")
    if not wevtutil:
        return None, "wevtutil not available"

    cmd = [wevtutil, "qe", str(evtx_path), "/lf:true", "/f:xml", "/e:Events", f"/c:{max_events}"]
    if event_ids:
        cond = " or ".join(f"EventID={eid}" for eid in event_ids)
        cmd.append(f"/q:*[System[({cond})]]")

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25)
    except Exception as exc:
        return None, f"wevtutil failed: {exc}"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        return None, f"wevtutil error: {err[:240]}"

    xml_out = (proc.stdout or "").strip()
    if not xml_out or "<Event" not in xml_out:
        return [], "Loaded 0 matching events via wevtutil."

    events, msg = parse_windows_xml_events(xml_out)
    if events is None:
        return None, msg
    if normalize_ecs:
        events = [normalize_ecs_event(ev) for ev in events]
    return events[:max_events], f"Parsed {len(events[:max_events])} event(s) via Windows wevtutil."


def _parse_evtx_with_python_evtx(
    evtx_path: Path,
    max_events: int,
    event_ids: list[int],
    normalize_ecs: bool,
) -> tuple[list[dict[str, Any]] | None, str]:
    try:
        from Evtx.Evtx import Evtx
    except Exception as exc:
        return None, f"python-evtx is not installed ({exc}). Install `python-evtx` to parse `.evtx` files."

    id_set = {str(eid) for eid in event_ids}
    events: list[dict[str, Any]] = []
    try:
        with Evtx(str(evtx_path)) as log:
            for record in log.records():
                try:
                    rec_xml = record.xml()
                except Exception:
                    continue
                parsed, _ = parse_windows_xml_events(rec_xml)
                if not parsed:
                    continue
                ev = normalize_ecs_event(parsed[0]) if normalize_ecs else parsed[0]
                if id_set:
                    ev_id = str(ev.get("EventID", "")).strip()
                    if ev_id not in id_set:
                        continue
                events.append(ev)
                if len(events) >= max_events:
                    break
    except Exception as exc:
        return None, f"Failed to read EVTX binary stream: {exc}"

    return events, f"Parsed {len(events)} event(s) via python-evtx."


def parse_evtx_bytes(
    raw_bytes: bytes,
    *,
    max_events: int = 500,
    event_ids: list[int] | None = None,
    normalize_ecs: bool = True,
) -> tuple[list[dict[str, Any]] | None, str]:
    """Parse a Windows `.evtx` binary log file into normalized Sigma-ready event dicts.

    Uses native Windows `wevtutil` for speed when available, falling back seamlessly to pure-Python `python-evtx`
    so `.evtx` dry-runs work across Windows, Linux, macOS, and GitHub Actions CI.
    """
    if not raw_bytes or len(raw_bytes) < 8:
        return None, "Uploaded `.evtx` file is empty or truncated."
    if not raw_bytes.startswith(b"ElfFile\x00"):
        return None, "Invalid `.evtx` header (expected Windows ElfFile binary event log)."

    cap = max(1, min(int(max_events), 5000))
    clean_ids = list(event_ids or [])

    with tempfile.NamedTemporaryFile(suffix=".evtx", delete=False) as tmp:
        tmp.write(raw_bytes)
        tmp_path = Path(tmp.name)

    try:
        if os.name == "nt":
            events, msg = _parse_evtx_with_wevtutil(tmp_path, cap, clean_ids, normalize_ecs)
            if events is not None:
                return events, msg

        events, msg = _parse_evtx_with_python_evtx(tmp_path, cap, clean_ids, normalize_ecs)
        return events, msg
    finally:
        tmp_path.unlink(missing_ok=True)


def evaluate_sigma_events(
    yaml_text: str,
    events: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]] | None, str]:
    """Evaluate a Sigma YAML rule deterministically against log events via pySigma's AST."""
    try:
        rule = SigmaRule.from_yaml(yaml_text)
    except Exception as e:
        return None, f"Failed to parse Sigma rule YAML: {e}"

    if not rule.detection.parsed_condition:
        return None, "Sigma rule has no parsed detection condition."

    root_ast = rule.detection.parsed_condition[0].parsed
    results: list[dict[str, Any]] = []

    for idx, event in enumerate(events, start=1):
        flat_event = _flatten_event(event)
        matched = _eval_ast_node(root_ast, flat_event)

        block_breakdown: dict[str, bool] = {}
        for det_name, det_obj in rule.detection.detections.items():
            try:
                det_ast = det_obj.postprocess(rule.detection)
                block_breakdown[det_name] = _eval_ast_node(det_ast, flat_event)
            except Exception:
                continue

        results.append(
            {
                "event_index": idx,
                "matched": matched,
                "blocks": block_breakdown,
                "event": event,
            }
        )

    return results, "OK"


def evaluate_package_events(
    pkg: DetectionPackage,
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Evaluate a batch of log events against every Sigma rule in a campaign package."""
    summary: list[dict[str, Any]] = []
    for idx, rule in enumerate(pkg.rules, start=1):
        results, msg = evaluate_sigma_events(rule.sigma_rule_yaml, events)
        if results is None:
            summary.append(
                {
                    "rule_index": idx,
                    "rule_slug": rule.rule_slug,
                    "kill_chain_phase": rule.kill_chain_phase,
                    "mitre_technique": rule.mitre_technique,
                    "matched_count": 0,
                    "total_events": len(events),
                    "matched_indices": [],
                    "error": msg,
                }
            )
            continue

        matched_indices = [item["event_index"] for item in results if item["matched"]]
        summary.append(
            {
                "rule_index": idx,
                "rule_slug": rule.rule_slug,
                "kill_chain_phase": rule.kill_chain_phase,
                "mitre_technique": rule.mitre_technique,
                "matched_count": len(matched_indices),
                "total_events": len(events),
                "matched_indices": matched_indices,
                "error": None,
            }
        )
    return summary


def _fixture_path(campaign_slug: str, rule_slug: str, output_root: Path = OUTPUT_ROOT) -> Path:
    safe_campaign = sanitize_slug(campaign_slug, fallback="cti_campaign")
    safe_rule = sanitize_slug(rule_slug, fallback="sigma_rule")
    return output_root / safe_campaign / "tests" / f"{safe_rule}.json"


def save_rule_fixture(
    campaign_slug: str,
    rule_slug: str,
    attack_events: list[dict[str, Any]],
    benign_events: list[dict[str, Any]],
    output_root: Path = OUTPUT_ROOT,
) -> Path:
    """Persist attack and benign dry-run regression fixtures for a Sigma rule."""
    path = _fixture_path(campaign_slug, rule_slug, output_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    fixture = DryRunFixture(attack_events=attack_events, benign_events=benign_events)
    path.write_text(fixture.model_dump_json(indent=2), encoding="utf-8")
    return path


def load_rule_fixture(
    campaign_slug: str,
    rule_slug: str,
    output_root: Path = OUTPUT_ROOT,
) -> DryRunFixture | None:
    """Load saved dry-run regression fixtures for a Sigma rule if present."""
    path = _fixture_path(campaign_slug, rule_slug, output_root)
    if not path.exists():
        return None
    try:
        return DryRunFixture.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def run_rule_regression_tests(yaml_text: str, fixture: DryRunFixture) -> dict[str, Any]:
    """Run saved attack (must match) and benign (must not match) events against a Sigma rule."""
    failures: list[str] = []
    attack_passed = 0
    benign_passed = 0

    if fixture.attack_events:
        atk_res, atk_msg = evaluate_sigma_events(yaml_text, fixture.attack_events)
        if atk_res is None:
            return {
                "passed": False,
                "attack_passed": 0,
                "attack_total": len(fixture.attack_events),
                "benign_passed": 0,
                "benign_total": len(fixture.benign_events),
                "failures": [atk_msg],
            }
        for item in atk_res:
            if item["matched"]:
                attack_passed += 1
            else:
                failures.append(f"Attack event #{item['event_index']} did NOT trigger an alert (regression).")

    if fixture.benign_events:
        ben_res, ben_msg = evaluate_sigma_events(yaml_text, fixture.benign_events)
        if ben_res is None:
            return {
                "passed": False,
                "attack_passed": attack_passed,
                "attack_total": len(fixture.attack_events),
                "benign_passed": 0,
                "benign_total": len(fixture.benign_events),
                "failures": [ben_msg],
            }
        for item in ben_res:
            if not item["matched"]:
                benign_passed += 1
            else:
                failures.append(f"Benign event #{item['event_index']} triggered a false positive.")

    return {
        "passed": len(failures) == 0,
        "attack_passed": attack_passed,
        "attack_total": len(fixture.attack_events),
        "benign_passed": benign_passed,
        "benign_total": len(fixture.benign_events),
        "failures": failures,
    }


def generate_sample_logs_for_rule(
    rule: SigmaRuleItem,
    model_name: str | None = None,
) -> tuple[SampleLogPair | None, str]:
    """Use Vertex AI to draft one matching malicious log and one benign administrative log."""
    active_model = (model_name or DEFAULT_MODEL).strip() or DEFAULT_MODEL
    try:
        client = get_genai_client()
        prompt = (
            "You are a Detection Engineering QA specialist. Given the following Sigma rule, generate:\n"
            "1) `attack_event_json`: A single flat JSON log event (e.g., Sysmon EventID 1 / Windows Security 4688 / network / file event) "
            "using the exact field names referenced in the rule's `detection` block so that the rule WILL match it.\n"
            "2) `benign_event_json`: A single flat JSON log event representing normal administrative activity using the same fields "
            "so that the rule WILL NOT match it.\n"
            "Return valid compact or pretty JSON strings in both fields.\n\n"
            f"Sigma Rule YAML:\n{rule.sigma_rule_yaml}"
        )
        response = client.models.generate_content(
            model=active_model,
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.2,
                response_mime_type="application/json",
                response_schema=SampleLogPair,
            ),
        )
        return response.parsed, "OK"
    except Exception as exc:
        return None, format_genai_error(exc, model_name=active_model)
