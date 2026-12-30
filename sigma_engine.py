"""Vertex AI detection generation, sigma-cli validation/compilation, quality linting, exports, and history."""

from __future__ import annotations

import difflib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
import zipfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

try:
    from sigma.data.mitre_attack import (
        mitre_attack_tactics as _PYSIGMA_TACTICS,
        mitre_attack_techniques as _PYSIGMA_TECHNIQUES,
        mitre_attack_techniques_tactics_mapping as _PYSIGMA_TECHNIQUE_TACTICS,
        mitre_attack_version as _PYSIGMA_ATTACK_VERSION,
    )
except Exception:
    _PYSIGMA_TACTICS = {}
    _PYSIGMA_TECHNIQUES = {}
    _PYSIGMA_TECHNIQUE_TACTICS = {}
    _PYSIGMA_ATTACK_VERSION = "20.1"

load_dotenv()

PROJECT_ID = os.getenv("GCP_PROJECT_ID")
LOCATION = os.getenv("GCP_LOCATION", "global")
DEFAULT_MODEL = os.getenv("VERTEX_MODEL", "gemini-3.8-flash")
RECOMMENDED_MODELS: list[str] = list(
    dict.fromkeys(
        [
            DEFAULT_MODEL,
            "gemini-3.8-flash",
            "gemini-3.1-pro-preview",
            "gemini-2.5-pro",
            "gemini-3.5-flash",
        ]
    )
)
RULE_DEPTH_PRESETS: dict[str, str] = {
    "Auto (3–5 kill-chain)": (
        "3 to 5 distinct, high-signal Sigma rules (fewer only if the report describes fewer behaviors)"
    ),
    "Focused (1–2 high-signal)": (
        "1 to 2 highest-signal, lowest-false-positive Sigma rules targeting the single most critical attacker behaviors"
    ),
    "Deep (5–8 rules)": (
        "5 to 8 distinct Sigma rules covering every actionable kill-chain stage, supporting tool, and evasion variant described in the report"
    ),
}
TARGET_ENV_OPTIONS: list[str] = [
    "Auto-detect",
    "Windows",
    "Linux",
    "Cloud / SaaS",
    "Network / Proxy",
]
OUTPUT_ROOT = Path("output")

FALLBACK_SIEM_TARGETS = ["lucene", "splunk", "esql", "eql", "splunk_spl2", "elastalert"]
FALLBACK_PIPELINES = ["ecs_windows", "sysmon", "splunk_windows", "windows-audit", "none"]

_ELASTIC_TARGETS = {"lucene", "esql", "eql", "elasticsearch", "opensearch"}
_PREFERRED_PIPELINE_ORDER = [
    "ecs_windows",
    "sysmon",
    "splunk_windows",
    "splunk_cim",
    "windows-audit",
    "windows-logsources",
    "ecs_windows_elastic_defend",
    "none",
]

_DEFAULT_TACTICS = {
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
}
VALID_TACTICS = set(_PYSIGMA_TACTICS.values()) if _PYSIGMA_TACTICS else set(_DEFAULT_TACTICS)
VALID_TECHNIQUES: dict[str, str] = dict(_PYSIGMA_TECHNIQUES) if _PYSIGMA_TECHNIQUES else {}
TECHNIQUE_TACTICS: dict[str, list[str]] = (
    {k.upper(): list(v) for k, v in _PYSIGMA_TECHNIQUE_TACTICS.items()} if _PYSIGMA_TECHNIQUE_TACTICS else {}
)
ATTACK_VERSION: str = str(_PYSIGMA_ATTACK_VERSION or "20.1")

# Deprecated pre-v20.1 ATT&CK technique IDs remapped cleanly to v20.1 equivalents when pySigma rejects old IDs
LEGACY_TECHNIQUE_REMAP: dict[str, str] = {
    "T1562": "T1685",
    "T1562.001": "T1685",
    "T1562.002": "T1685.001",
    "T1562.003": "T1690",
    "T1562.004": "T1686",
    "T1562.006": "T1685",
    "T1562.007": "T1686.001",
    "T1562.008": "T1685.002",
    "T1562.009": "T1688",
    "T1562.010": "T1689",
    "T1562.012": "T1685.004",
    "T1070.001": "T1685.005",
    "T1070.002": "T1685.006",
}

KILL_CHAIN_TACTIC_ORDER: list[str] = [
    t
    for t in [
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "stealth",
        "defense-evasion",
        "defense-impairment",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    ]
    if t in VALID_TACTICS
]
for _extra_tac in sorted(VALID_TACTICS):
    if _extra_tac not in KILL_CHAIN_TACTIC_ORDER:
        KILL_CHAIN_TACTIC_ORDER.append(_extra_tac)

VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


class SigmaRuleItem(BaseModel):
    rule_slug: str = Field(
        description="Short lowercase snake_case filename slug (e.g., pdq_deploy_lateral_movement)"
    )
    kill_chain_phase: str = Field(
        description="MITRE ATT&CK Tactic / Kill Chain phase (e.g., Initial Access, Credential Access, Lateral Movement, Exfiltration)"
    )
    mitre_technique: str = Field(
        description="Exact MITRE ATT&CK Technique ID and name (e.g., T1048.003 - Exfiltration Over Unencrypted Non-C2 Protocol)"
    )
    hunt_hypothesis: str = Field(
        description="Targeted threat hunting hypothesis for this specific attacker behavior"
    )
    required_telemetry: list[str] = Field(
        description="Specific Windows Event IDs or Sysmon Event IDs required"
    )
    false_positives: list[str] = Field(
        description="Legitimate administrative or enterprise activities that could trigger this rule"
    )
    sigma_rule_yaml: str = Field(
        description="Complete, valid Sigma detection rule in pure YAML format without markdown fences"
    )


class ProjectSource(BaseModel):
    source_id: str = Field(default_factory=lambda: f"src_{uuid.uuid4().hex[:8]}")
    title: str
    source_type: str = "paste"  # url | pdf | file | paste | sample
    origin: str = ""
    content: str
    included: bool = True
    added_at: str = Field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))


class GeneratedPackageResponse(BaseModel):
    """Focused structured-output schema passed to Vertex AI (excludes local project/intel metadata)."""

    campaign_slug: str = Field(
        description="Short lowercase snake_case name for the overall intrusion (e.g., confluence_lockbit_intrusion)"
    )
    campaign_summary: str = Field(
        description="2-3 sentence technical summary of the intrusion flow from initial access to objective"
    )
    rules: list[SigmaRuleItem] = Field(
        description="List of distinct, high-signal Sigma rules covering different stages of the attack chain"
    )


class DetectionPackage(BaseModel):
    campaign_slug: str = Field(
        description="Short lowercase snake_case name for the overall intrusion (e.g., confluence_lockbit_intrusion)"
    )
    project_name: str = Field(
        default="",
        description="Human-readable investigation/project display name",
    )
    project_description: str = Field(
        default="",
        description="Optional short analyst brief for this project",
    )
    campaign_summary: str = Field(
        default="",
        description="2-3 sentence technical summary of the intrusion flow from initial access to objective",
    )
    created_at: str = Field(
        default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"),
        description="Local timestamp when generated",
    )
    updated_at: str = Field(
        default="",
        description="Local timestamp when last modified",
    )
    source_label: str = Field(
        default="Manual Text Input",
        description="Source URL, filename, or label",
    )
    model_used: str = Field(
        default="",
        description="Vertex AI model identifier used to draft this detection pack",
    )
    sources: list[ProjectSource] = Field(
        default_factory=list,
        description="Multi-report CTI sources attached to this project",
    )
    include_intel_in_prompt: bool = Field(
        default=True,
        description="Automatically include enriched KEV/VT/Abuse.ch behavioral context when generating rules",
    )
    rules: list[SigmaRuleItem] = Field(
        default_factory=list,
        description="List of distinct, high-signal Sigma rules covering different stages of the attack chain",
    )
    enriched_cves: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Optional CISA KEV CVE enrichment snapshots attached to this campaign",
    )
    enriched_iocs: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Optional VirusTotal / Abuse.ch IOC enrichment snapshots attached to this campaign",
    )


def sanitize_slug(raw: str, fallback: str = "untitled") -> str:
    """Sanitize LLM- or user-provided slugs to safe lowercase filesystem identifiers."""
    cleaned = re.sub(r"[^a-z0-9_-]+", "_", (raw or "").strip().lower())
    cleaned = re.sub(r"_+", "_", cleaned).strip("_-")
    return cleaned[:80] if cleaned else fallback


def compute_yaml_diff(
    old_yaml: str,
    new_yaml: str,
    from_label: str = "before",
    to_label: str = "after",
) -> str:
    """Return a clean unified diff between two Sigma YAML strings, or empty string if identical."""
    old_lines = (old_yaml or "").strip().splitlines()
    new_lines = (new_yaml or "").strip().splitlines()
    if old_lines == new_lines:
        return ""
    diff_lines = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=from_label,
            tofile=to_label,
            lineterm="",
            n=3,
        )
    )
    return "\n".join(diff_lines)


def format_genai_error(exc: Exception, model_name: str | None = None) -> str:
    """Convert Vertex AI / GCP auth / network exceptions into clear, actionable user messages."""
    active_model = (model_name or DEFAULT_MODEL).strip() or DEFAULT_MODEL
    msg = str(exc)
    lower = msg.lower()
    if not PROJECT_ID:
        return (
            "Vertex AI is not configured: `GCP_PROJECT_ID` is missing from `.env`. "
            "Set `GCP_PROJECT_ID` and `GCP_LOCATION=global`, then restart the app."
        )
    if "defaultcredentialserror" in type(exc).__name__.lower() or "credentials" in lower or "adc" in lower:
        return (
            "Google Cloud Application Default Credentials (ADC) were not found or expired. "
            "Run `gcloud auth application-default login` or set `GOOGLE_APPLICATION_CREDENTIALS`."
        )
    if "429" in msg or "resource_exhausted" in lower or "quota" in lower:
        return "Vertex AI rate limit or quota exceeded (HTTP 429). Wait a moment and retry."
    if "403" in msg or "permission_denied" in lower:
        return (
            f"Permission denied calling Vertex AI in project `{PROJECT_ID}` (HTTP 403). "
            "Verify the Vertex AI API is enabled and your IAM account has `roles/aiplatform.user`."
        )
    if "404" in msg or "not_found" in lower:
        return (
            f"Vertex AI model `{active_model}` was not found in location `{LOCATION}`. "
            "Pick another model in the sidebar or check `GCP_LOCATION` / `VERTEX_MODEL` in `.env`."
        )
    return f"Vertex AI request failed: {msg}"


def get_genai_client() -> genai.Client:
    """Create a Google GenAI client configured for Vertex AI."""
    if not PROJECT_ID:
        raise ValueError("GCP_PROJECT_ID is not set in environment or .env.")
    return genai.Client(vertexai=True, project=PROJECT_ID, location=LOCATION)


def _resolve_sigma_cli() -> str:
    """Resolve the sigma CLI binary inside the active Python environment or PATH."""
    exe_name = "sigma.exe" if os.name == "nt" else "sigma"
    venv_sigma = Path(sys.executable).parent / exe_name
    if venv_sigma.exists():
        return str(venv_sigma)
    return shutil.which("sigma") or "sigma"


def list_installed_siem_targets() -> list[str]:
    """Discover installed sigma-cli conversion targets, falling back to known defaults."""
    try:
        proc = subprocess.run(
            [_resolve_sigma_cli(), "list", "targets"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            return list(FALLBACK_SIEM_TARGETS)

        targets: list[str] = []
        for line in proc.stdout.splitlines():
            stripped = line.strip()
            if not stripped.startswith("|"):
                continue
            cols = [c.strip() for c in stripped.strip("|").split("|")]
            if not cols:
                continue
            ident = cols[0]
            if ident and ident.lower() != "identifier" and re.fullmatch(r"[a-z0-9_-]+", ident):
                targets.append(ident)
        if targets:
            preferred = [t for t in ("lucene", "splunk", "esql", "eql", "splunk_spl2") if t in targets]
            extras = [t for t in targets if t not in preferred]
            return preferred + extras
    except Exception:
        pass
    return list(FALLBACK_SIEM_TARGETS)


def list_compatible_pipelines(target_siem: str) -> list[str]:
    """Return sigma-cli pipelines authoritatively compatible with `target_siem`."""
    target_lower = (target_siem or "lucene").strip().lower()
    if target_lower.startswith("splunk"):
        fallback = ["sysmon", "splunk_windows", "splunk_cim", "windows-audit", "none"]
    elif target_lower in _ELASTIC_TARGETS:
        fallback = ["ecs_windows", "sysmon", "windows-audit", "none"]
    else:
        fallback = ["sysmon", "windows-audit", "windows-logsources", "none"]

    try:
        # Ask sigma-cli directly for pipelines intended for this exact target
        proc = subprocess.run(
            [_resolve_sigma_cli(), "list", "pipelines", target_lower],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            return fallback

        compatible: list[str] = []
        for line in proc.stdout.splitlines():
            stripped = line.strip()
            if not stripped.startswith("|"):
                continue
            cols = [c.strip() for c in stripped.strip("|").split("|")]
            if not cols:
                continue
            col_id = cols[0]
            if not col_id or col_id.lower() == "identifier":
                continue
            if re.fullmatch(r"[a-z0-9_-]+", col_id) and col_id not in compatible:
                compatible.append(col_id)

        if compatible:
            ordered = [p for p in _PREFERRED_PIPELINE_ORDER if p in compatible]
            extras = [p for p in compatible if p not in ordered]
            result = ordered + extras
            if "none" not in result:
                result.append("none")
            return result
    except Exception:
        pass
    return fallback


def _append_if_compatible(
    dest: list[str],
    pipeline_id: str,
    backends_text: str,
    target_lower: str,
) -> None:
    if not re.fullmatch(r"[a-z0-9_-]+", pipeline_id):
        return
    tokens = {tok.strip().lower() for tok in re.split(r"[\s,]+", backends_text) if tok.strip()}
    is_match = (
        "all" in tokens
        or target_lower in tokens
        or (target_lower in _ELASTIC_TARGETS and "elasticsearch" in tokens)
    )
    if is_match and pipeline_id not in dest:
        dest.append(pipeline_id)


def default_pipeline_for_target(target_siem: str, compatible_pipelines: list[str]) -> str:
    """Choose the best default pipeline for a target SIEM from compatible choices."""
    target_lower = (target_siem or "").strip().lower()
    preferred = (
        ("sysmon", "splunk_windows", "windows-audit", "none")
        if target_lower.startswith("splunk")
        else ("ecs_windows", "sysmon", "windows-audit", "none")
    )
    for cand in preferred:
        if cand in compatible_pipelines:
            return cand
    return compatible_pipelines[0] if compatible_pipelines else "none"


def clean_yaml_fences(raw_yaml: str) -> str:
    """Strip optional markdown YAML code fences returned by an LLM."""
    cleaned = raw_yaml.strip()
    cleaned = re.sub(r"^```(?:yaml|yml)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def normalize_sigma_yaml(raw_yaml: str) -> str:
    """Strip markdown fences and normalize ATT&CK tag formatting (hyphenated lowercase tactics/techniques)."""
    cleaned = clean_yaml_fences(raw_yaml)

    # Fix underscored ATT&CK tactic tags (e.g., attack.credential_access -> attack.credential-access)
    for tactic in VALID_TACTICS:
        if "-" in tactic:
            underscored = tactic.replace("-", "_")
            cleaned = re.sub(
                rf"\battack\.{re.escape(underscored)}\b",
                f"attack.{tactic}",
                cleaned,
                flags=re.IGNORECASE,
            )

    # Map legacy defense-evasion / defense_evasion when installed pySigma uses TA0005=stealth
    if "stealth" in VALID_TACTICS and "defense-evasion" not in VALID_TACTICS:
        cleaned = re.sub(
            r"\battack\.defense[-_]evasion\b",
            "attack.stealth",
            cleaned,
            flags=re.IGNORECASE,
        )

    # Lowercase uppercase technique tags (e.g., attack.T1003.001 -> attack.t1003.001)
    cleaned = re.sub(
        r"\battack\.(T\d{4}(?:\.\d{3})?)\b",
        lambda m: f"attack.{m.group(1).lower()}",
        cleaned,
    )

    # Auto-remap deprecated pre-v20.1 ATT&CK technique tags when installed pySigma rejects them (e.g. t1562.001 -> t1685)
    if VALID_TECHNIQUES:
        def _remap_tech(match: re.Match[str]) -> str:
            tech_upper = match.group(1).upper()
            replacement = LEGACY_TECHNIQUE_REMAP.get(tech_upper)
            if replacement and tech_upper not in VALID_TECHNIQUES and replacement in VALID_TECHNIQUES:
                return f"attack.{replacement.lower()}"
            return f"attack.{tech_upper.lower()}"

        cleaned = re.sub(
            r"\battack\.(t\d{4}(?:\.\d{3})?)\b",
            _remap_tech,
            cleaned,
            flags=re.IGNORECASE,
        )
    return cleaned


def _parse_sigma_check_issues(check_output: str) -> list[str]:
    """Extract clean, readable advisory lines from `sigma check` output without temp paths or ASCII tables."""
    parsed_issues: list[str] = []
    for line in check_output.splitlines():
        stripped = line.strip()
        if not stripped.startswith("issue="):
            continue
        sev_match = re.search(r"\bseverity=(\S+)", stripped)
        desc_match = re.search(r"\bdescription=(.+?)(?=\s+\w+=|$)", stripped)
        issue_match = re.search(r"\bissue=(\S+)", stripped)
        # Capture any trailing context fields other than rule=<temp_path>
        extras = [
            f"{k}={v}"
            for k, v in re.findall(r"\b(\w+)=([^\s]+)", stripped)
            if k not in {"issue", "severity", "description", "rule"}
        ]
        sev = (sev_match.group(1) if sev_match else "info").upper()
        desc = desc_match.group(1).strip() if desc_match else (issue_match.group(1) if issue_match else stripped)
        suffix = f" ({', '.join(extras)})" if extras else ""
        parsed_issues.append(f"`sigma check` ({sev}): {desc}{suffix}")
    return parsed_issues


def validate_sigma_yaml(yaml_text: str) -> tuple[bool, str]:
    """Validate Sigma YAML syntax and schema using `sigma check`."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False, encoding="utf-8") as tmp:
        tmp.write(yaml_text)
        tmp_path = tmp.name

    try:
        proc = subprocess.run(
            [_resolve_sigma_cli(), "check", "--fail-on-error", tmp_path],
            capture_output=True,
            text=True,
        )
        output = (proc.stdout + "\n" + proc.stderr).strip()
        return proc.returncode == 0, output
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def convert_sigma_yaml(yaml_text: str, target: str, pipeline: str) -> str:
    """Compile Sigma YAML into a target SIEM query using `sigma convert`."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yml", delete=False, encoding="utf-8") as tmp:
        tmp.write(yaml_text)
        tmp_path = tmp.name

    try:
        cmd = [_resolve_sigma_cli(), "convert", "-t", target]
        if pipeline and pipeline != "none":
            cmd.extend(["-p", pipeline])
        cmd.append(tmp_path)

        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            return f"[Conversion Error]\n{proc.stderr.strip()}"
        return proc.stdout.strip()
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def _has_overly_broad_wildcard(obj: Any) -> bool:
    """Recursively check detection definitions for bare `*` or single-character wildcards."""
    if isinstance(obj, str):
        stripped = obj.strip()
        return stripped in {"*", "**", "?", "*.*"}
    if isinstance(obj, list):
        return any(_has_overly_broad_wildcard(item) for item in obj)
    if isinstance(obj, dict):
        return any(_has_overly_broad_wildcard(v) for k, v in obj.items() if k != "condition")
    return False


def analyze_rule_quality(yaml_text: str) -> dict[str, Any]:
    """Run `sigma check` plus SigmaHQ style & hygiene checks and return a 0–100 quality report."""
    schema_valid, check_output = validate_sigma_yaml(yaml_text)
    warnings: list[str] = []

    try:
        parsed = yaml.safe_load(yaml_text)
        if not isinstance(parsed, dict):
            parsed = {}
    except yaml.YAMLError as exc:
        return {
            "score": 0,
            "grade": "F",
            "schema_valid": False,
            "warnings": [f"YAML parse error: {exc}"],
            "checks": {},
        }

    if not schema_valid:
        parsed_err = _parse_sigma_check_issues(check_output)
        if parsed_err:
            warnings.extend(parsed_err)
        else:
            warnings.append(f"`sigma check` failed: {check_output}")
    elif "issue" in check_output.lower() and "0 issue" not in check_output.lower():
        parsed_adv = _parse_sigma_check_issues(check_output)
        if parsed_adv:
            warnings.extend(parsed_adv)
        else:
            warnings.append("`sigma check` reported non-fatal validation advisories.")

    # UUID check
    valid_uuid = False
    raw_id = parsed.get("id")
    if isinstance(raw_id, str):
        try:
            uuid.UUID(raw_id)
            valid_uuid = True
        except ValueError:
            valid_uuid = False
    if not valid_uuid:
        warnings.append("Missing or non-UUID `id` field.")

    # ATT&CK tags check
    tags = parsed.get("tags") or []
    has_attack_tag = isinstance(tags, list) and any(
        isinstance(t, str) and re.search(r"attack\.t\d{4}", t, flags=re.IGNORECASE) for t in tags
    )
    if not has_attack_tag:
        warnings.append("Missing MITRE ATT&CK technique tag (e.g., `attack.t1059`).")

    # Logsource specificity check
    logsource = parsed.get("logsource") or {}
    has_logsource = isinstance(logsource, dict) and bool(
        logsource.get("product") and (logsource.get("category") or logsource.get("service"))
    )
    if not has_logsource:
        warnings.append("`logsource` should specify both `product` and `category` or `service`.")

    # Severity level check
    level = str(parsed.get("level", "")).strip().lower()
    has_level = level in VALID_LEVELS
    if not has_level:
        warnings.append("Missing or invalid Sigma `level` (low/medium/high/critical).")

    # False positives documented
    fps = parsed.get("falsepositives") or []
    has_falsepositives = isinstance(fps, list) and any(str(item).strip() for item in fps)
    if not has_falsepositives:
        warnings.append("Document expected `falsepositives` in the YAML header.")

    # Wildcard hygiene
    detection = parsed.get("detection") or {}
    clean_wildcards = not _has_overly_broad_wildcard(detection)
    if not clean_wildcards:
        warnings.append("Detection contains an overly broad wildcard (`*` or `?`).")

    checks = {
        "schema_valid": schema_valid,
        "valid_uuid": valid_uuid,
        "attack_tag": has_attack_tag,
        "logsource_complete": has_logsource,
        "valid_level": has_level,
        "falsepositives_documented": has_falsepositives,
        "clean_wildcards": clean_wildcards,
    }
    weights = {
        "schema_valid": 40,
        "valid_uuid": 10,
        "attack_tag": 15,
        "logsource_complete": 10,
        "valid_level": 10,
        "falsepositives_documented": 5,
        "clean_wildcards": 10,
    }
    score = sum(weights[k] for k, ok in checks.items() if ok)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 55:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "schema_valid": schema_valid,
        "warnings": warnings,
        "checks": checks,
    }


def repair_single_rule(
    client: genai.Client,
    rule: SigmaRuleItem,
    error_msg: str,
    today: str,
    model_name: str | None = None,
) -> SigmaRuleItem:
    """Ask Gemini to fix a Sigma rule that failed `sigma check` validation."""
    active_model = (model_name or DEFAULT_MODEL).strip() or DEFAULT_MODEL
    repair_prompt = (
        f"Today's date is {today}. The following Sigma rule failed `sigma check` validation:\n\n"
        f"Validation Error:\n{error_msg}\n\n"
        f"Invalid YAML:\n{rule.sigma_rule_yaml}\n\n"
        "Fix the Sigma schema/syntax issue while preserving the detection logic and return the corrected SigmaRuleItem. "
        "Output pure YAML in sigma_rule_yaml without markdown backticks."
    )
    response = client.models.generate_content(
        model=active_model,
        contents=repair_prompt,
        config=types.GenerateContentConfig(
            temperature=0.1,
            response_mime_type="application/json",
            response_schema=SigmaRuleItem,
        ),
    )
    repaired: SigmaRuleItem = response.parsed
    repaired.rule_slug = sanitize_slug(repaired.rule_slug, fallback=sanitize_slug(rule.rule_slug, "sigma_rule"))
    repaired.sigma_rule_yaml = normalize_sigma_yaml(repaired.sigma_rule_yaml)
    return repaired


def tune_single_rule(
    rule: SigmaRuleItem,
    tuning_instruction: str,
    model_name: str | None = None,
) -> tuple[SigmaRuleItem | None, str]:
    """Apply false-positive exclusions or refinements and re-validate with self-repair."""
    active_model = (model_name or DEFAULT_MODEL).strip() or DEFAULT_MODEL
    try:
        client = get_genai_client()
        today = datetime.now().strftime("%Y-%m-%d")

        tune_prompt = (
            f"You are a Senior Detection Engineer. Today's date is {today}.\n"
            "Modify the following Sigma rule to apply the requested false-positive tuning or detection refinement.\n"
            "Use clean Sigma exclusion blocks (e.g., `filter_main_*` or `filter_optional_*`) and update the `condition` "
            "(e.g., `selection and not 1 of filter_*`). Update the `false_positives` list to document what was excluded.\n\n"
            f"Tuning Request:\n{tuning_instruction}\n\n"
            f"Current SigmaRuleItem:\n{rule.model_dump_json(indent=2)}\n\n"
            "Return the updated SigmaRuleItem with pure YAML in `sigma_rule_yaml` (no markdown fences)."
        )

        response = client.models.generate_content(
            model=active_model,
            contents=tune_prompt,
            config=types.GenerateContentConfig(
                temperature=0.15,
                response_mime_type="application/json",
                response_schema=SigmaRuleItem,
            ),
        )

        tuned: SigmaRuleItem = response.parsed
        tuned.rule_slug = sanitize_slug(tuned.rule_slug, fallback=sanitize_slug(rule.rule_slug, "sigma_rule"))
        tuned.sigma_rule_yaml = normalize_sigma_yaml(tuned.sigma_rule_yaml)

        for attempt in range(3):
            is_valid, check_msg = validate_sigma_yaml(tuned.sigma_rule_yaml)
            if is_valid:
                return tuned, "OK"
            if attempt < 2:
                tuned = repair_single_rule(client, tuned, check_msg, today, model_name=active_model)

        return None, "Tuned rule failed Sigma schema validation after retries."
    except Exception as exc:
        return None, format_genai_error(exc, model_name=active_model)


def generate_kill_chain_package(
    cti_text: str,
    source_label: str,
    on_status: Callable[[str], None] | None = None,
    rule_depth: str = "Auto (3–5 kill-chain)",
    target_env: str = "Auto-detect",
    model_name: str | None = None,
    existing_rules: list[SigmaRuleItem] | None = None,
) -> tuple[DetectionPackage | None, str]:
    """Generate and self-heal a multi-stage kill-chain Sigma detection package.

    When `existing_rules` is provided (Smart Append mode), instructs Gemini to draft ONLY new,
    non-duplicate rules for behaviors not already covered by the existing project rules.
    """
    notify = on_status or (lambda _msg: None)
    active_model = (model_name or DEFAULT_MODEL).strip() or DEFAULT_MODEL
    depth_guidance = RULE_DEPTH_PRESETS.get(rule_depth, RULE_DEPTH_PRESETS["Auto (3–5 kill-chain)"])
    env_guidance = (
        f"Prioritize `{target_env}` logsources, event schemas, and field names whenever applicable. "
        if target_env and target_env != "Auto-detect"
        else ""
    )
    existing_guidance = ""
    if existing_rules:
        existing_lines = [
            f"- {r.rule_slug} ({r.kill_chain_phase} | {r.mitre_technique}): {r.hunt_hypothesis[:140]}"
            for r in existing_rules
        ]
        existing_guidance = (
            "\n\nSMART APPEND MODE: This project ALREADY contains the following validated Sigma rules:\n"
            + "\n".join(existing_lines)
            + "\nDo NOT duplicate any of the existing rules above. Draft ONLY net-new Sigma rules covering "
            "distinct behaviors, tools, or kill-chain stages in the provided CTI that are NOT yet covered."
        )
    try:
        client = get_genai_client()
        today = datetime.now().strftime("%Y-%m-%d")

        system_instruction = (
            f"You are a Senior Detection Engineer. Today's date is {today}. "
            f"Analyze the provided CTI report(s) and extract a multi-stage kill-chain detection package containing {depth_guidance}. "
            "Cover separate phases of the intrusion (e.g., Initial Access, Execution, Persistence, Credential Access, "
            "Lateral Movement, Exfiltration) rather than duplicating the same binary. "
            f"{env_guidance}"
            "Include common evasion variants (such as DLL export ordinals or renamed binaries). "
            "Include a valid UUID `id`, lowercase hyphenated MITRE ATT&CK `tags` using only these valid tactics "
            f"({', '.join(sorted(VALID_TACTICS))}) plus valid ATT&CK v{ATTACK_VERSION} technique IDs "
            "(e.g., `attack.t1003.001`; use `attack.t1685` / `attack.defense-impairment` instead of deprecated `attack.t1562.*`), "
            "`level`, and `falsepositives` in every Sigma rule. "
            "Use standard Sigma/Sysmon field names (Image, CommandLine, ParentImage, OriginalFileName, TargetFilename, "
            "DestinationHostname, QueryName) and set the Sigma date field to today's date. "
            "Output pure YAML in sigma_rule_yaml without markdown backticks."
            f"{existing_guidance}"
        )

        mode_label = "Smart Append" if existing_rules else "fresh pack"
        notify(f"Extracting kill-chain behaviors ({mode_label}) via Vertex AI (`{active_model}`)...")
        response = client.models.generate_content(
            model=active_model,
            contents=f"Analyze this CTI report material and generate a kill-chain detection pack:\n\n{cti_text}",
            config=types.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.2,
                response_mime_type="application/json",
                response_schema=GeneratedPackageResponse,
            ),
        )

        gen_resp: GeneratedPackageResponse = response.parsed
        now_ts = datetime.now().strftime("%Y-%m-%d %H:%M")
        pkg = DetectionPackage(
            campaign_slug=sanitize_slug(gen_resp.campaign_slug, fallback="cti_campaign"),
            campaign_summary=gen_resp.campaign_summary,
            created_at=now_ts,
            updated_at=now_ts,
            source_label=source_label,
            model_used=active_model,
            rules=list(gen_resp.rules),
        )
        validated_rules: list[SigmaRuleItem] = []

        for idx, rule in enumerate(pkg.rules, start=1):
            rule.rule_slug = sanitize_slug(rule.rule_slug, fallback=f"rule_{idx:02d}")
            rule.sigma_rule_yaml = normalize_sigma_yaml(rule.sigma_rule_yaml)
            notify(f"Validating Rule {idx}/{len(pkg.rules)}: `{rule.rule_slug}`...")

            passed = False
            for attempt in range(3):
                is_valid, check_msg = validate_sigma_yaml(rule.sigma_rule_yaml)
                if is_valid:
                    notify(f"[OK] `{rule.rule_slug}` passed schema check.")
                    validated_rules.append(rule)
                    passed = True
                    break

                notify(f"[WARN] `{rule.rule_slug}` failed check (attempt {attempt + 1}), repairing...")
                if attempt < 2:
                    rule = repair_single_rule(client, rule, check_msg, today, model_name=active_model)

            if not passed:
                notify(f"[SKIP] `{rule.rule_slug}` could not be auto-repaired and was excluded.")

        pkg.rules = validated_rules
        if not validated_rules:
            return None, "No generated rules passed `sigma check` validation after repair attempts."
        return pkg, "OK"
    except Exception as exc:
        err_msg = format_genai_error(exc, model_name=active_model)
        notify(f"[ERROR] {err_msg}")
        return None, err_msg


def transcribe_cti_images(
    images: list[tuple[str, bytes, str]],
    model_name: str | None = None,
    context_hint: str = "",
) -> tuple[str | None, str]:
    """Use Vertex AI Gemini multimodal vision to transcribe technical CTI screenshots into clean text.

    Each item in `images` is `(label, raw_bytes, mime_type)`. Preserves verbatim command lines,
    parent/child process trees, file paths, registry keys, Event IDs, and IOCs so they feed both
    the Project Intel & IOCs hub and Sigma rule generation.
    """
    if not images:
        return None, "Provide at least one screenshot image to transcribe."

    active_model = (model_name or DEFAULT_MODEL).strip() or DEFAULT_MODEL
    batch = images[:8]
    try:
        client = get_genai_client()
        prompt_parts: list[Any] = [
            (
                "You are a Senior Threat Intelligence & Detection Engineer reading technical screenshots from a "
                "cyber threat report (such as terminal command lines, PowerShell/bash scripts, Process Hacker / "
                "Sysmon / Event Viewer logs, sandbox process trees, registry editor keys, SIEM tables, or network captures).\n\n"
                "Extract ALL actionable technical telemetry verbatim from each screenshot:\n"
                "- Exact command lines, flags, script code, DLL export names/ordinals, and arguments\n"
                "- Parent -> child process chains, executable names, and full file paths\n"
                "- Registry keys/values, scheduled task names, service names, and Event IDs\n"
                "- Network indicators (IPs, domains, URLs, ports, user-agents) and file hashes\n"
                "- Output clean Markdown with one `### Screenshot: <label>` section per image.\n"
                "- Preserve literal syntax accurately; NEVER invent text not visible in the image.\n"
                "- If a screenshot is purely decorative (e.g. a banner or generic icon), write "
                "`No actionable technical telemetry visible.` for that image."
                + (f"\n\nSource context: {context_hint}" if context_hint else "")
            )
        ]
        for label, raw_bytes, mime_type in batch:
            prompt_parts.append(f"Image label: {label}")
            prompt_parts.append(types.Part.from_bytes(data=raw_bytes, mime_type=mime_type))

        response = client.models.generate_content(
            model=active_model,
            contents=prompt_parts,
            config=types.GenerateContentConfig(temperature=0.1),
        )
        extracted_text = (getattr(response, "text", None) or "").strip()
        if not extracted_text:
            return None, "Gemini returned an empty transcription for the provided screenshot(s)."
        return extracted_text, "OK"
    except Exception as exc:
        return None, format_genai_error(exc, model_name=active_model)


def _extract_rule_attack_tags(yaml_text: str, mitre_technique: str, kill_chain_phase: str) -> tuple[list[str], list[str]]:
    """Extract normalized ATT&CK technique IDs and tactic slugs from a rule's YAML and metadata."""
    tech_ids: list[str] = []
    tactics: list[str] = []

    try:
        parsed = yaml.safe_load(yaml_text)
        tags = parsed.get("tags", []) if isinstance(parsed, dict) else []
    except Exception:
        tags = []

    for raw_tag in tags if isinstance(tags, list) else []:
        if not isinstance(raw_tag, str):
            continue
        t_clean = raw_tag.strip().lower().removeprefix("attack.")
        if re.fullmatch(r"t\d{4}(?:\.\d{3})?", t_clean):
            tid = t_clean.upper()
            if VALID_TECHNIQUES and tid not in VALID_TECHNIQUES and tid in LEGACY_TECHNIQUE_REMAP:
                tid = LEGACY_TECHNIQUE_REMAP[tid]
            if tid not in tech_ids:
                tech_ids.append(tid)
        else:
            tac_slug = t_clean.replace("_", "-")
            if tac_slug == "defense-evasion" and "stealth" in VALID_TACTICS and "defense-evasion" not in VALID_TACTICS:
                tac_slug = "stealth"
            if tac_slug in VALID_TACTICS and tac_slug not in tactics:
                tactics.append(tac_slug)

    if not tech_ids and mitre_technique:
        for m in re.findall(r"T\d{4}(?:\.\d{3})?", mitre_technique, flags=re.IGNORECASE):
            tid = m.upper()
            if VALID_TECHNIQUES and tid not in VALID_TECHNIQUES and tid in LEGACY_TECHNIQUE_REMAP:
                tid = LEGACY_TECHNIQUE_REMAP[tid]
            if tid not in tech_ids:
                tech_ids.append(tid)

    phase_slug = (kill_chain_phase or "").strip().lower().replace("_", "-").replace(" ", "-")
    if phase_slug == "defense-evasion" and "stealth" in VALID_TACTICS and "defense-evasion" not in VALID_TACTICS:
        phase_slug = "stealth"
    if phase_slug in VALID_TACTICS and phase_slug not in tactics:
        tactics.append(phase_slug)

    return tech_ids, tactics


def build_attack_coverage_data(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate MITRE ATT&CK coverage across pack and/or library rules for heatmap rendering and gap analysis.

    Each entry dict expects: title, rule_slug, mitre_technique, kill_chain_phase, sigma_rule_yaml,
    source, status, and optional library_id / level.
    """
    tactic_order = list(KILL_CHAIN_TACTIC_ORDER)
    tactic_label_map = {t: t.replace("-", " ").title() for t in tactic_order}

    # Map (tactic_slug, technique_id) -> list of matching rule dicts
    cell_rules: dict[tuple[str, str], list[dict[str, Any]]] = {}
    technique_rules: dict[str, list[dict[str, Any]]] = {}
    tactic_techniques: dict[str, set[str]] = {t: set() for t in tactic_order}
    tactic_rule_keys: dict[str, set[str]] = {t: set() for t in tactic_order}
    mapped_rule_ids: set[str] = set()

    for idx, entry in enumerate(entries):
        rule_uid = str(entry.get("rule_uid") or f"{entry.get('source', '')}:{entry.get('rule_slug', '')}:{idx}")
        tech_ids, rule_tactics = _extract_rule_attack_tags(
            str(entry.get("sigma_rule_yaml") or ""),
            str(entry.get("mitre_technique") or ""),
            str(entry.get("kill_chain_phase") or ""),
        )
        if not tech_ids:
            continue

        mapped_rule_ids.add(rule_uid)
        for tid in tech_ids:
            technique_rules.setdefault(tid, []).append(entry)
            # Prefer authoritative pySigma ATT&CK tactic mapping for this technique; fall back to rule tags
            mapped_tacs = [t for t in TECHNIQUE_TACTICS.get(tid, []) if t in tactic_techniques]
            if not mapped_tacs:
                mapped_tacs = [t for t in rule_tactics if t in tactic_techniques]
            if not mapped_tacs and tactic_order:
                mapped_tacs = ["execution" if "execution" in tactic_techniques else tactic_order[0]]

            for tac in mapped_tacs:
                tactic_techniques[tac].add(tid)
                tactic_rule_keys[tac].add(rule_uid)
                cell_rules.setdefault((tac, tid), []).append(entry)

    tactic_summary: list[dict[str, Any]] = []
    blind_spot_tactics: list[str] = []
    for tac in tactic_order:
        tech_cnt = len(tactic_techniques[tac])
        rule_cnt = len(tactic_rule_keys[tac])
        label = tactic_label_map[tac]
        tactic_summary.append(
            {
                "tactic_slug": tac,
                "Tactic": label,
                "Techniques": tech_cnt,
                "Rules": rule_cnt,
            }
        )
        if tech_cnt == 0:
            blind_spot_tactics.append(label)

    # Sort covered techniques by tactic order then technique ID
    covered_techniques: list[dict[str, Any]] = []
    heatmap_cells: list[dict[str, Any]] = []
    for (tac, tid), matched in sorted(
        cell_rules.items(),
        key=lambda kv: (tactic_order.index(kv[0][0]) if kv[0][0] in tactic_order else 99, kv[0][1]),
    ):
        tech_name = VALID_TECHNIQUES.get(tid, "ATT&CK Technique")
        prod_count = sum(1 for r in matched if str(r.get("status", "")).lower() == "production")
        heatmap_cells.append(
            {
                "tactic_slug": tac,
                "Tactic": tactic_label_map.get(tac, tac.title()),
                "Technique ID": tid,
                "Technique": f"{tid} · {tech_name}",
                "Name": tech_name,
                "Rules": len(matched),
                "Production": prod_count,
                "Statuses": ", ".join(sorted({str(r.get("status") or "Pack") for r in matched})),
                "Sources": ", ".join(sorted({str(r.get("source") or "—") for r in matched})),
            }
        )

    for tid in sorted(technique_rules.keys()):
        matched = technique_rules[tid]
        tech_name = VALID_TECHNIQUES.get(tid, "ATT&CK Technique")
        tacs = [tactic_label_map.get(t, t.title()) for t in TECHNIQUE_TACTICS.get(tid, []) if t in tactic_label_map]
        covered_techniques.append(
            {
                "Technique ID": tid,
                "Name": tech_name,
                "Tactics": ", ".join(tacs) if tacs else "—",
                "Rules": len(matched),
                "Statuses": ", ".join(sorted({str(r.get("status") or "Pack") for r in matched})),
                "Sources": ", ".join(sorted({str(r.get("source") or "—") for r in matched})),
                "matched_rules": matched,
            }
        )

    return {
        "attack_version": ATTACK_VERSION,
        "total_tactics": len(tactic_order),
        "covered_tactics": sum(1 for row in tactic_summary if row["Techniques"] > 0),
        "covered_techniques_count": len(technique_rules),
        "mapped_rules_count": len(mapped_rule_ids),
        "total_rules_count": len(entries),
        "blind_spot_tactics": blind_spot_tactics,
        "tactic_summary": tactic_summary,
        "heatmap_cells": heatmap_cells,
        "covered_techniques": covered_techniques,
    }


def build_navigator_layer_from_entries(
    entries: list[dict[str, Any]],
    layer_name: str = "Strata ATT&CK Coverage",
    description: str = "Aggregated detection coverage from Strata.",
) -> str:
    """Build a MITRE ATT&CK Navigator v4.5 JSON layer from arbitrary pack/library rule metadata dicts."""
    agg: dict[str, dict[str, Any]] = {}
    for entry in entries:
        tech_ids, rule_tactics = _extract_rule_attack_tags(
            str(entry.get("sigma_rule_yaml") or ""),
            str(entry.get("mitre_technique") or ""),
            str(entry.get("kill_chain_phase") or ""),
        )
        for tid in tech_ids:
            rec = agg.setdefault(tid, {"count": 0, "comments": [], "sources": set(), "tactic": ""})
            rec["count"] += 1
            rec["comments"].append(
                f"[{entry.get('status', 'Pack')} | {entry.get('source', 'Strata')}] {entry.get('title', entry.get('rule_slug', ''))}"
            )
            rec["sources"].add(str(entry.get("source") or "Strata"))
            if not rec["tactic"]:
                tacs = TECHNIQUE_TACTICS.get(tid) or rule_tactics
                if tacs:
                    rec["tactic"] = tacs[0]

    techniques = []
    for tid, info in sorted(agg.items()):
        item: dict[str, Any] = {
            "techniqueID": tid,
            "score": info["count"],
            "comment": "\n".join(info["comments"]),
            "enabled": True,
            "metadata": [{"name": "Sources", "value": ", ".join(sorted(info["sources"]))}],
            "showSubtechniques": "." in tid,
        }
        if info["tactic"] in VALID_TACTICS:
            item["tactic"] = info["tactic"]
        techniques.append(item)

    max_score = max((t["score"] for t in techniques), default=1)
    layer = {
        "name": layer_name,
        "versions": {"attack": "18", "navigator": "5.2.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": description,
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Network"]},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#93c5fd", "#2563eb", "#1d4ed8"],
            "minValue": 1,
            "maxValue": max(max_score, 2),
        },
        "legendItems": [
            {"label": "1 rule mapped", "color": "#93c5fd"},
            {"label": f"{max(max_score, 2)}+ rules mapped", "color": "#1d4ed8"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#1e293b",
    }
    return json.dumps(layer, indent=2)


def build_navigator_layer(pkg: DetectionPackage) -> str:
    """Build a MITRE ATT&CK Navigator v4.5 JSON layer from a single detection package."""
    techniques = []
    for idx, rule in enumerate(pkg.rules, start=1):
        match = re.search(r"T\d{4}(?:\.\d{3})?", rule.mitre_technique, flags=re.IGNORECASE)
        if not match:
            continue
        tech_id = match.group(0).upper()
        tactic_slug = rule.kill_chain_phase.strip().lower().replace(" ", "-")

        entry: dict[str, Any] = {
            "techniqueID": tech_id,
            "score": 100,
            "color": "#e6550d",
            "comment": f"[Rule {idx}: {rule.rule_slug}.yml] {rule.hunt_hypothesis}",
            "enabled": True,
            "metadata": [{"name": "Sigma Rule", "value": f"{idx:02d}_{rule.rule_slug}.yml"}],
            "showSubtechniques": "." in tech_id,
        }
        if tactic_slug in VALID_TACTICS:
            entry["tactic"] = tactic_slug

        techniques.append(entry)

    layer = {
        "name": f"Strata: {pkg.campaign_slug}",
        "versions": {
            "attack": "18",
            "navigator": "5.2.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": pkg.campaign_summary,
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Network"]},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ff6666ff", "#ffe766ff", "#8ec843ff"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Strata Detection Coverage", "color": "#e6550d"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#205b8f",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    return json.dumps(layer, indent=2)


def build_combined_navigator_layer(packages: list[DetectionPackage]) -> str:
    """Merge all saved campaigns into a single ATT&CK Navigator v4.5 coverage heatmap."""
    buckets: dict[tuple[str, str | None], dict[str, Any]] = {}
    total_rules = 0

    for pkg in packages:
        for idx, rule in enumerate(pkg.rules, start=1):
            match = re.search(r"T\d{4}(?:\.\d{3})?", rule.mitre_technique, flags=re.IGNORECASE)
            if not match:
                continue
            total_rules += 1
            tech_id = match.group(0).upper()
            tactic_slug = rule.kill_chain_phase.strip().lower().replace(" ", "-")
            tactic_key = tactic_slug if tactic_slug in VALID_TACTICS else None
            key = (tech_id, tactic_key)

            if key not in buckets:
                buckets[key] = {
                    "techniqueID": tech_id,
                    "score": 0,
                    "enabled": True,
                    "showSubtechniques": "." in tech_id,
                    "comments": [],
                    "metadata": [],
                }
                if tactic_key:
                    buckets[key]["tactic"] = tactic_key

            buckets[key]["score"] += 1
            buckets[key]["comments"].append(f"[{pkg.campaign_slug}] {rule.rule_slug}.yml")
            buckets[key]["metadata"].append(
                {"name": pkg.campaign_slug, "value": f"{idx:02d}_{rule.rule_slug}.yml"}
            )

    max_score = max((b["score"] for b in buckets.values()), default=1)
    techniques = []
    for entry in buckets.values():
        comments = entry.pop("comments")
        entry["comment"] = f"Covered by {entry['score']} rule(s): " + "; ".join(comments)
        techniques.append(entry)

    layer = {
        "name": f"Strata Combined Coverage ({len(packages)} campaigns, {total_rules} rules)",
        "versions": {
            "attack": "18",
            "navigator": "5.2.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": "Aggregated MITRE ATT&CK detection coverage across all saved Strata campaigns.",
        "filters": {"platforms": ["Windows", "Linux", "macOS", "Network"]},
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "sum",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#ffe766ff", "#fdae6bff", "#e6550dff"],
            "minValue": 1,
            "maxValue": max(1, max_score),
        },
        "legendItems": [
            {"label": "1 Rule Coverage", "color": "#ffe766"},
            {"label": f"{max(1, max_score)}+ Rules Coverage", "color": "#e6550d"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#205b8f",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    return json.dumps(layer, indent=2)


def build_zip_bundle(
    pkg: DetectionPackage,
    target_siem: str,
    pipeline: str,
    query_compiler: Callable[[str, str, str], str] = convert_sigma_yaml,
) -> bytes:
    """Package validated Sigma rules, SIEM queries, Markdown report, and Navigator JSON into a ZIP."""
    buf = io.BytesIO()
    md_sections = [
        f"# Kill-Chain Hunt & Detection Pack: `{pkg.campaign_slug}`",
        f"- **Generated:** {pkg.created_at}",
        f"- **Source:** `{pkg.source_label}`",
        f"- **Target SIEM:** `{target_siem}` (Pipeline: `{pipeline}`)",
        f"\n## Intrusion Summary\n{pkg.campaign_summary}\n",
    ]

    if pkg.enriched_cves or pkg.enriched_iocs:
        md_sections.append("## Threat Intel Enrichment (CISA KEV · VirusTotal · Abuse.ch)\n")
        if pkg.enriched_cves:
            md_sections.append("### CVEs (CISA KEV)")
            for cve in pkg.enriched_cves:
                kev_flag = "CONFIRMED EXPLOITED (KEV)" if cve.get("in_kev") else "Not in KEV"
                md_sections.append(
                    f"- **{cve.get('cve_id', '—')}** — {kev_flag} | "
                    f"{cve.get('vendor', '—')} {cve.get('product', '')} ({cve.get('name', '—')}) | "
                    f"Ransomware: {cve.get('ransomware_use', '—')}"
                )
            md_sections.append("")
        if pkg.enriched_iocs:
            md_sections.append("### IOCs (VirusTotal & Abuse.ch)")
            for ioc in pkg.enriched_iocs:
                md_sections.append(
                    f"- `[{str(ioc.get('ioc_type', '')).upper()}]` `{ioc.get('indicator', '')}` — "
                    f"VT: `{ioc.get('vt_score', '—')}` ({ioc.get('vt_verdict', '—')}) | "
                    f"Abuse.ch: `{ioc.get('abusech', '—')}` | PE: `{ioc.get('original_filename', '—')}`"
                )
            md_sections.append("")

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, rule in enumerate(pkg.rules, start=1):
            safe_slug = sanitize_slug(rule.rule_slug, fallback=f"rule_{idx:02d}")
            filename = f"{idx:02d}_{safe_slug}.yml"
            compiled = query_compiler(rule.sigma_rule_yaml, target_siem, pipeline)

            zf.writestr(f"rules/{filename}", rule.sigma_rule_yaml)
            zf.writestr(f"queries/{idx:02d}_{safe_slug}_{target_siem}.txt", compiled)

            telemetry_md = "\n".join(f"- {t}" for t in rule.required_telemetry)
            fp_md = "\n".join(f"- {fp}" for fp in rule.false_positives)
            md_sections.append(
                f"---\n## {idx}. [{rule.kill_chain_phase}] {rule.mitre_technique}\n"
                f"**Hunt Hypothesis:** {rule.hunt_hypothesis}\n\n"
                f"**Required Telemetry:**\n{telemetry_md}\n\n"
                f"**Expected False Positives:**\n{fp_md}\n\n"
                f"### Sigma Rule (`{filename}`)\n```yaml\n{rule.sigma_rule_yaml}\n```\n\n"
                f"### Compiled Query (`{target_siem}`)\n```text\n{compiled}\n```\n"
            )

        zf.writestr("kill_chain_hunt_report.md", "\n".join(md_sections))
        zf.writestr(f"{sanitize_slug(pkg.campaign_slug, 'campaign')}_navigator_layer.json", build_navigator_layer(pkg))

    return buf.getvalue()


def _safe_campaign_dir(campaign_slug: str, output_root: Path) -> Path:
    """Resolve a sanitized campaign directory strictly within `output_root`."""
    safe_campaign = sanitize_slug(campaign_slug, fallback="cti_campaign")
    root_resolved = output_root.resolve()
    target = (root_resolved / safe_campaign).resolve()
    if root_resolved not in target.parents:
        raise ValueError(f"Unsafe campaign directory path for slug: {campaign_slug}")
    return target


def save_package_to_disk(pkg: DetectionPackage, output_root: Path = OUTPUT_ROOT) -> Path:
    """Persist project metadata, sources, rules, Navigator layer, and package.json under `output/<campaign_slug>/`."""
    pkg.campaign_slug = sanitize_slug(pkg.campaign_slug, fallback="cti_campaign")
    pkg.updated_at = datetime.now().strftime("%Y-%m-%d %H:%M")
    out_dir = _safe_campaign_dir(pkg.campaign_slug, output_root)
    out_dir.mkdir(parents=True, exist_ok=True)

    for old_yml in out_dir.glob("*.yml"):
        old_yml.unlink()

    for idx, rule in enumerate(pkg.rules, start=1):
        rule.rule_slug = sanitize_slug(rule.rule_slug, fallback=f"rule_{idx:02d}")
        (out_dir / f"{idx:02d}_{rule.rule_slug}.yml").write_text(rule.sigma_rule_yaml, encoding="utf-8")

    (out_dir / f"{pkg.campaign_slug}_navigator_layer.json").write_text(
        build_navigator_layer(pkg), encoding="utf-8"
    )
    (out_dir / "package.json").write_text(pkg.model_dump_json(indent=2), encoding="utf-8")
    return out_dir


def _load_legacy_folder_as_package(folder: Path) -> DetectionPackage | None:
    """Reconstruct a DetectionPackage from a legacy output folder that only contains `.yml` rules."""
    yml_files = sorted(folder.glob("*.yml"))
    if not yml_files:
        return None

    rules: list[SigmaRuleItem] = []
    for yml_path in yml_files:
        try:
            raw_yaml = yml_path.read_text(encoding="utf-8")
            parsed = yaml.safe_load(raw_yaml) or {}
            if not isinstance(parsed, dict):
                continue
        except Exception:
            continue

        stem = re.sub(r"^\d+_", "", yml_path.stem)
        tags = parsed.get("tags") or []
        tactic = "Execution"
        technique = "Unknown Technique"
        for tag in tags if isinstance(tags, list) else []:
            if not isinstance(tag, str):
                continue
            tag_lower = tag.lower().removeprefix("attack.")
            if re.fullmatch(r"t\d{4}(?:\.\d{3})?", tag_lower):
                technique = f"{tag_lower.upper()} - {parsed.get('title', stem)}"
            elif tag_lower.replace("_", "-") in VALID_TACTICS:
                tactic = tag_lower.replace("_", " ").replace("-", " ").title()

        logsource = parsed.get("logsource") or {}
        telemetry_parts = [
            f"{k}: {v}" for k, v in logsource.items() if isinstance(logsource, dict) and v
        ]
        fps = parsed.get("falsepositives") or ["Review environment-specific administrative tools."]
        if isinstance(fps, str):
            fps = [fps]

        rules.append(
            SigmaRuleItem(
                rule_slug=sanitize_slug(stem, fallback="legacy_rule"),
                kill_chain_phase=tactic,
                mitre_technique=technique,
                hunt_hypothesis=str(parsed.get("description") or parsed.get("title") or "Imported Sigma rule."),
                required_telemetry=telemetry_parts or ["Standard Sigma logsource telemetry"],
                false_positives=[str(fp) for fp in fps],
                sigma_rule_yaml=raw_yaml.strip(),
            )
        )

    if not rules:
        return None

    mtime_str = datetime.fromtimestamp(folder.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
    return DetectionPackage(
        campaign_slug=sanitize_slug(folder.name, fallback="legacy_campaign"),
        campaign_summary=(
            f"Imported legacy detection pack `{folder.name}` containing {len(rules)} Sigma rule(s) "
            "found on disk without a package.json manifest."
        ),
        created_at=mtime_str,
        source_label="Imported Legacy Folder",
        rules=rules,
    )


def list_saved_packages(output_root: Path = OUTPUT_ROOT) -> list[tuple[Path, DetectionPackage]]:
    """Return saved detection packages (including legacy YAML-only folders), sorted newest-first."""
    if not output_root.exists():
        return []

    entries: list[tuple[float, Path, DetectionPackage]] = []
    for folder in output_root.iterdir():
        if not folder.is_dir():
            continue
        pkg_file = folder / "package.json"
        if pkg_file.exists():
            try:
                loaded = DetectionPackage.model_validate_json(pkg_file.read_text(encoding="utf-8"))
                entries.append((pkg_file.stat().st_mtime, folder, loaded))
                continue
            except Exception:
                pass

        legacy = _load_legacy_folder_as_package(folder)
        if legacy is not None:
            entries.append((folder.stat().st_mtime, folder, legacy))

    entries.sort(key=lambda item: item[0], reverse=True)
    return [(folder, pkg) for _, folder, pkg in entries]


def delete_saved_package(folder: Path) -> None:
    """Remove a saved campaign directory from disk."""
    shutil.rmtree(folder, ignore_errors=True)


# Authoritative Sigma logsource -> required telemetry channels, Event IDs & audit prerequisites
_TELEMETRY_CATALOG: dict[tuple[str, str], dict[str, str]] = {
    ("windows", "process_creation"): {
        "telemetry": "Sysmon Event ID 1 or Windows Security 4688",
        "prerequisite": "Enable Sysmon ProcessCreate (or GPO Audit Process Creation + Include command line in 4688).",
    },
    ("windows", "network_connection"): {
        "telemetry": "Sysmon Event ID 3 or Windows Security 5156 (WFP)",
        "prerequisite": "Enable Sysmon NetworkConnect logging or Audit Filtering Platform Connection.",
    },
    ("windows", "dns_query"): {
        "telemetry": "Sysmon Event ID 22 or DNS Client Operational 3008",
        "prerequisite": "Enable Sysmon DnsQuery (Sysmon v10+) or Windows DNS Client logging.",
    },
    ("windows", "file_event"): {
        "telemetry": "Sysmon Event ID 11",
        "prerequisite": "Enable Sysmon FileCreate rules for sensitive and staging directories.",
    },
    ("windows", "file_change"): {
        "telemetry": "Sysmon Event ID 2 / 11",
        "prerequisite": "Enable Sysmon FileCreate / FileCreateTime monitoring.",
    },
    ("windows", "file_delete"): {
        "telemetry": "Sysmon Event ID 23 / 26",
        "prerequisite": "Enable Sysmon FileDelete / FileDeleteDetected logging.",
    },
    ("windows", "file_access"): {
        "telemetry": "Windows Security 4663 / Sysmon",
        "prerequisite": "Enable Audit File System + SACL on monitored directories.",
    },
    ("windows", "registry_set"): {
        "telemetry": "Sysmon Event ID 13 or Security 4657",
        "prerequisite": "Enable Sysmon RegistryEvent (Value Set) or Audit Registry.",
    },
    ("windows", "registry_add"): {
        "telemetry": "Sysmon Event ID 12 or Security 4657",
        "prerequisite": "Enable Sysmon RegistryEvent (Object create/delete).",
    },
    ("windows", "registry_event"): {
        "telemetry": "Sysmon Event ID 12 / 13 / 14 or Security 4657",
        "prerequisite": "Enable Sysmon RegistryEvent monitoring for persistence and policy keys.",
    },
    ("windows", "image_load"): {
        "telemetry": "Sysmon Event ID 7",
        "prerequisite": "Enable scoped Sysmon ImageLoad rules (filter noisy OS paths).",
    },
    ("windows", "driver_load"): {
        "telemetry": "Sysmon Event ID 6 or System 7045",
        "prerequisite": "Enable Sysmon DriverLoad (with signature status) or System Service Control Manager logs.",
    },
    ("windows", "create_remote_thread"): {
        "telemetry": "Sysmon Event ID 8",
        "prerequisite": "Enable Sysmon CreateRemoteThread monitoring.",
    },
    ("windows", "process_access"): {
        "telemetry": "Sysmon Event ID 10",
        "prerequisite": "Enable scoped Sysmon ProcessAccess (especially targeting lsass.exe).",
    },
    ("windows", "pipe_created"): {
        "telemetry": "Sysmon Event ID 17 / 18",
        "prerequisite": "Enable Sysmon PipeEvent (Pipe Created / Connected).",
    },
    ("windows", "wmi_event"): {
        "telemetry": "Sysmon Event ID 19 / 20 / 21 or WMI-Activity 5861",
        "prerequisite": "Enable Sysmon WmiEvent logging or Microsoft-Windows-WMI-Activity/Operational.",
    },
    ("windows", "ps_script"): {
        "telemetry": "PowerShell Operational Event ID 4104",
        "prerequisite": "Enable GPO Turn on PowerShell Script Block Logging.",
    },
    ("windows", "ps_module"): {
        "telemetry": "PowerShell Operational Event ID 4103",
        "prerequisite": "Enable GPO Turn on PowerShell Module Logging.",
    },
    ("windows", "ps_classic_start"): {
        "telemetry": "Windows PowerShell Event ID 400 / 800",
        "prerequisite": "Collect classic Windows PowerShell event log channel.",
    },
    ("windows", "powershell"): {
        "telemetry": "PowerShell Operational 4103 / 4104",
        "prerequisite": "Enable Script Block Logging and Module Logging via GPO.",
    },
    ("windows", "security"): {
        "telemetry": "Windows Security Event Log",
        "prerequisite": "Forward Windows Security channel with Advanced Audit Policies enabled.",
    },
    ("windows", "system"): {
        "telemetry": "Windows System Event Log (e.g. 7045, 7036)",
        "prerequisite": "Forward Windows System channel (Service Control Manager events).",
    },
    ("windows", "windefend"): {
        "telemetry": "Windows Defender Operational (1116, 1117, 5001, 5007)",
        "prerequisite": "Forward Microsoft-Windows-Windows Defender/Operational channel.",
    },
    ("windows", "taskscheduler"): {
        "telemetry": "TaskScheduler Operational (106, 140, 141, 200) or Security 4698",
        "prerequisite": "Enable Microsoft-Windows-TaskScheduler/Operational and Audit Other Object Access Events.",
    },
    ("windows", "firewall_as"): {
        "telemetry": "Windows Firewall Advanced Security (2004, 2005, 2006)",
        "prerequisite": "Forward Microsoft-Windows-Windows Firewall With Advanced Security/Firewall.",
    },
    ("linux", "process_creation"): {
        "telemetry": "Linux auditd (SYSCALL execve) or Sysmon for Linux (Event ID 1)",
        "prerequisite": "Configure auditd execve rules or deploy SysmonForLinux.",
    },
    ("linux", "auditd"): {
        "telemetry": "Linux auditd",
        "prerequisite": "Enable auditd daemon and forward /var/log/audit/audit.log to SIEM.",
    },
    ("linux", "network_connection"): {
        "telemetry": "Sysmon for Linux (Event ID 3) or auditd connect",
        "prerequisite": "Enable SysmonForLinux NetworkConnect or socket syscall auditing.",
    },
    ("aws", "cloudtrail"): {
        "telemetry": "AWS CloudTrail",
        "prerequisite": "Enable multi-region CloudTrail management (and S3/Lambda data) events.",
    },
    ("azure", "auditlogs"): {
        "telemetry": "Microsoft Entra ID / Azure AuditLogs",
        "prerequisite": "Stream Entra ID AuditLogs and SignInLogs to your SIEM.",
    },
    ("m365", "audit"): {
        "telemetry": "Microsoft 365 Unified Audit Log",
        "prerequisite": "Enable Purview Unified Audit Logging and ingest into SIEM.",
    },
    ("okta", "okta"): {
        "telemetry": "Okta System Log",
        "prerequisite": "Configure Okta System Log API collector.",
    },
    ("", "proxy"): {
        "telemetry": "HTTP/HTTPS Web Proxy Logs",
        "prerequisite": "Ingest proxy access logs (URL, user-agent, status, bytes, dest host).",
    },
    ("", "webserver"): {
        "telemetry": "Web Server Access / Error Logs (IIS, Apache, Nginx)",
        "prerequisite": "Forward HTTP request URI, method, status, client IP, and user-agent fields.",
    },
    ("", "firewall"): {
        "telemetry": "Perimeter / Network Firewall Logs",
        "prerequisite": "Ingest allowed/denied connection logs with src/dst IP, port, and protocol.",
    },
    ("", "dns"): {
        "telemetry": "DNS Resolver / Recursive Query Logs",
        "prerequisite": "Collect DNS query name, query type, client IP, and response code.",
    },
}


def _extract_explicit_event_ids(obj: Any, found: set[int]) -> None:
    """Recursively harvest explicit EventID integer values referenced inside a Sigma detection block."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            k_base = str(k).split("|")[0].strip().lower()
            if k_base in {"eventid", "event_id", "event.code", "winlog.event_id"}:
                vals = v if isinstance(v, list) else [v]
                for item in vals:
                    if isinstance(item, int):
                        found.add(item)
                    elif isinstance(item, str) and item.strip().isdigit():
                        found.add(int(item.strip()))
            else:
                _extract_explicit_event_ids(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _extract_explicit_event_ids(item, found)


def analyze_telemetry_readiness(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize required SIEM logsources, Event IDs, and audit prerequisites across a set of Sigma rules."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    all_event_ids: set[int] = set()
    sysmon_needed = False

    for entry in entries:
        yaml_text = str(entry.get("sigma_rule_yaml") or "")
        title = str(entry.get("title") or entry.get("rule_slug") or "Untitled Rule")
        status = str(entry.get("status") or "Pack")
        try:
            parsed = yaml.safe_load(yaml_text)
            if not isinstance(parsed, dict):
                parsed = {}
        except Exception:
            parsed = {}

        ls = parsed.get("logsource") or {}
        if not isinstance(ls, dict):
            ls = {}
        product = str(ls.get("product") or "").strip().lower()
        cat_or_svc = str(ls.get("category") or ls.get("service") or "generic").strip().lower()

        rule_eids: set[int] = set()
        _extract_explicit_event_ids(parsed.get("detection"), rule_eids)
        all_event_ids.update(rule_eids)

        key = (product or "any", cat_or_svc)
        rec = groups.get(key)
        if rec is None:
            catalog_hit = (
                _TELEMETRY_CATALOG.get((product, cat_or_svc))
                or _TELEMETRY_CATALOG.get(("", cat_or_svc))
                or {
                    "telemetry": f"{(product or 'Generic').title()} · {cat_or_svc}",
                    "prerequisite": f"Ensure `{product or 'target'}` `{cat_or_svc}` telemetry is ingested and field-mapped in your SIEM.",
                }
            )
            if "sysmon" in catalog_hit["telemetry"].lower():
                sysmon_needed = True
            rec = {
                "product": product or "any",
                "source_type": cat_or_svc,
                "Logsource": f"{product or 'any'} / {cat_or_svc}",
                "Required Telemetry": catalog_hit["telemetry"],
                "Enablement / Audit Prerequisite": catalog_hit["prerequisite"],
                "explicit_event_ids": set(),
                "rule_titles": [],
                "prod_count": 0,
            }
            groups[key] = rec

        rec["explicit_event_ids"].update(rule_eids)
        rec["rule_titles"].append(title)
        if status.lower() == "production":
            rec["prod_count"] += 1

    rows: list[dict[str, Any]] = []
    for rec in sorted(groups.values(), key=lambda r: (-len(r["rule_titles"]), r["Logsource"])):
        eids_sorted = sorted(rec["explicit_event_ids"])
        eid_str = ", ".join(str(e) for e in eids_sorted) if eids_sorted else "Mapped via pipeline"
        rows.append(
            {
                "Logsource": rec["Logsource"],
                "Required Telemetry": rec["Required Telemetry"],
                "Explicit Event IDs": eid_str,
                "Rules": len(rec["rule_titles"]),
                "Production": rec["prod_count"],
                "Enablement / Audit Prerequisite": rec["Enablement / Audit Prerequisite"],
                "rule_titles": rec["rule_titles"],
            }
        )

    return {
        "total_rules": len(entries),
        "unique_logsources": len(rows),
        "explicit_event_ids": sorted(all_event_ids),
        "sysmon_recommended": sysmon_needed,
        "rows": rows,
    }


def format_telemetry_readiness_markdown(readiness: dict[str, Any], scope_label: str) -> str:
    """Format the telemetry readiness checklist as a clean Markdown deployment checklist."""
    lines = [
        f"# Strata Telemetry Readiness Checklist — {scope_label}",
        "",
        f"- **Rules analyzed:** {readiness['total_rules']}",
        f"- **Unique logsources required:** {readiness['unique_logsources']}",
        f"- **Sysmon recommended:** {'Yes' if readiness['sysmon_recommended'] else 'No'}",
        f"- **Explicit Event IDs referenced:** "
        + (", ".join(str(e) for e in readiness["explicit_event_ids"]) or "None (mapped via pipeline)"),
        "",
        "| Ready | Logsource | Required Telemetry | Explicit Event IDs | Rules | Enablement / Audit Prerequisite |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for row in readiness["rows"]:
        lines.append(
            f"| [ ] | `{row['Logsource']}` | {row['Required Telemetry']} | "
            f"{row['Explicit Event IDs']} | {row['Rules']} | {row['Enablement / Audit Prerequisite']} |"
        )
    return "\n".join(lines) + "\n"
