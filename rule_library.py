"""Personal Detection-as-Code Rule Library: storage, tagging, filtering, bulk regression checks, and exports."""

from __future__ import annotations

import io
import json
import re
import uuid
import zipfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from dry_run import (
    DryRunFixture,
    load_rule_fixture,
    run_rule_regression_tests,
)
from sigma_engine import (
    OUTPUT_ROOT,
    VALID_LEVELS,
    VALID_TACTICS,
    SigmaRuleItem,
    convert_sigma_yaml,
    default_pipeline_for_target,
    list_compatible_pipelines,
    normalize_sigma_yaml,
    sanitize_slug,
    validate_sigma_yaml,
)

LIBRARY_ROOT = OUTPUT_ROOT / "rule_library"
RULE_STATUSES = ["Draft", "Tested", "Production", "Archived"]
MAX_RULE_HISTORY = 10

BLANK_SIGMA_TEMPLATE = """title: New Custom Detection Rule
id: {rule_uuid}
status: experimental
description: Describe the attacker behavior this rule detects.
date: {today}
tags:
  - attack.execution
  - attack.t1059
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\example.exe'
    CommandLine|contains: '--flag'
  condition: selection
falsepositives:
  - Legitimate administrative usage
level: medium
"""


class RuleRevision(BaseModel):
    saved_at: str
    reason: str = "Edit"
    sigma_rule_yaml: str


class LibraryRule(BaseModel):
    library_id: str
    rule_slug: str
    title: str
    sigma_id: str = ""
    kill_chain_phase: str = "Execution"
    mitre_technique: str = "Unknown Technique"
    level: str = "medium"
    status: str = "Draft"
    custom_tags: list[str] = Field(default_factory=list)
    notes: str = ""
    source_campaign: str = "Manual"
    hunt_hypothesis: str = ""
    required_telemetry: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list)
    sigma_rule_yaml: str
    history: list[RuleRevision] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))
    updated_at: str = Field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))


def make_blank_sigma_template() -> str:
    """Return a valid starter Sigma rule YAML with a fresh UUID and today's date."""
    return BLANK_SIGMA_TEMPLATE.format(
        rule_uuid=str(uuid.uuid4()),
        today=datetime.now().strftime("%Y-%m-%d"),
    )


def parse_tags_csv(raw_tags: str) -> list[str]:
    """Parse comma- or whitespace-separated user tags into clean, deduplicated lowercase tags."""
    seen: set[str] = set()
    cleaned: list[str] = []
    for part in re.split(r"[,;\n]+", raw_tags or ""):
        tag = re.sub(r"\s+", "-", part.strip().lower())
        tag = re.sub(r"[^a-z0-9_.-]+", "", tag)
        if tag and tag not in seen:
            seen.add(tag)
            cleaned.append(tag)
    return cleaned


def normalize_tags(raw_tags: list[str] | str | None) -> list[str]:
    """Normalize a list of tags or a comma-separated string into clean deduplicated lowercase tags."""
    if raw_tags is None:
        return []
    if isinstance(raw_tags, str):
        return parse_tags_csv(raw_tags)
    seen: set[str] = set()
    cleaned: list[str] = []
    for item in raw_tags:
        for tag in parse_tags_csv(str(item)):
            if tag not in seen:
                seen.add(tag)
                cleaned.append(tag)
    return cleaned


def extract_yaml_metadata(yaml_text: str) -> dict[str, Any]:
    """Extract title, sigma_id, level, phase, technique, description, telemetry, and falsepositives from Sigma YAML."""
    try:
        parsed = yaml.safe_load(yaml_text)
        if not isinstance(parsed, dict):
            parsed = {}
    except Exception:
        parsed = {}

    title = str(parsed.get("title") or "Untitled Sigma Rule").strip()
    sigma_id = str(parsed.get("id") or "").strip()
    raw_level = str(parsed.get("level") or "medium").strip().lower()
    level = raw_level if raw_level in VALID_LEVELS else "medium"
    description = str(parsed.get("description") or "").strip()

    tags = parsed.get("tags") or []
    phase = "Execution"
    technique = "Unknown Technique"
    for tag in tags if isinstance(tags, list) else []:
        if not isinstance(tag, str):
            continue
        t_low = tag.strip().lower().removeprefix("attack.")
        if re.fullmatch(r"t\d{4}(?:\.\d{3})?", t_low):
            technique = f"{t_low.upper()} - {title}"
        elif t_low.replace("_", "-") in VALID_TACTICS:
            phase = t_low.replace("_", " ").replace("-", " ").title()

    logsource = parsed.get("logsource") or {}
    telemetry = (
        [f"{k}: {v}" for k, v in logsource.items() if v]
        if isinstance(logsource, dict)
        else []
    )
    fps_raw = parsed.get("falsepositives") or []
    if isinstance(fps_raw, str):
        fps = [fps_raw]
    elif isinstance(fps_raw, list):
        fps = [str(x) for x in fps_raw if str(x).strip()]
    else:
        fps = []

    return {
        "title": title,
        "sigma_id": sigma_id,
        "level": level,
        "kill_chain_phase": phase,
        "mitre_technique": technique,
        "description": description,
        "required_telemetry": telemetry or ["Standard Sigma logsource telemetry"],
        "false_positives": fps or ["Review legitimate administrative activity"],
    }


def _index_path(library_root: Path) -> Path:
    return library_root / "library.json"


def _rules_dir(library_root: Path) -> Path:
    return library_root / "rules"


def _tests_dir(library_root: Path) -> Path:
    return library_root / "tests"


def _tags_path(library_root: Path) -> Path:
    return library_root / "tags.json"


def load_saved_tags(library_root: Path = LIBRARY_ROOT) -> list[str]:
    """Return sorted union of remembered custom tags (`tags.json`) and tags currently on saved rules."""
    tags: set[str] = set()
    t_path = _tags_path(library_root)
    if t_path.exists():
        try:
            raw = json.loads(t_path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                tags.update(normalize_tags(raw))
        except Exception:
            pass
    for rule in load_library(library_root):
        tags.update(normalize_tags(rule.custom_tags))
    return sorted(tags)


def remember_tags(tags: list[str] | str | None, library_root: Path = LIBRARY_ROOT) -> list[str]:
    """Persist any newly created custom tags into `output/rule_library/tags.json` for future autocomplete."""
    incoming = normalize_tags(tags)
    existing = set(load_saved_tags(library_root))
    merged = sorted(existing | set(incoming))
    if incoming or not _tags_path(library_root).exists():
        library_root.mkdir(parents=True, exist_ok=True)
        _tags_path(library_root).write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


def load_library(library_root: Path = LIBRARY_ROOT) -> list[LibraryRule]:
    """Load all saved library rules from `library.json`, sorted newest-updated first."""
    idx_file = _index_path(library_root)
    if not idx_file.exists():
        return []
    try:
        raw = json.loads(idx_file.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            return []
        rules = [LibraryRule.model_validate(item) for item in raw]
        rules.sort(key=lambda r: (r.updated_at, r.created_at, r.library_id), reverse=True)
        return rules
    except Exception:
        return []


def save_library(rules: list[LibraryRule], library_root: Path = LIBRARY_ROOT) -> None:
    """Persist `library.json` and sync standalone `.yml` copies under `rules/`."""
    library_root.mkdir(parents=True, exist_ok=True)
    r_dir = _rules_dir(library_root)
    r_dir.mkdir(parents=True, exist_ok=True)

    valid_ids = {r.library_id for r in rules}
    for old_yml in r_dir.glob("*.yml"):
        if old_yml.stem not in valid_ids:
            old_yml.unlink(missing_ok=True)

    for rule in rules:
        (r_dir / f"{rule.library_id}.yml").write_text(rule.sigma_rule_yaml, encoding="utf-8")

    payload = [r.model_dump() for r in rules]
    _index_path(library_root).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _unique_library_id(base_slug: str, existing_ids: set[str]) -> str:
    safe = sanitize_slug(base_slug, fallback="sigma_rule")
    if safe not in existing_ids:
        return safe
    counter = 2
    while f"{safe}_{counter}" in existing_ids:
        counter += 1
    return f"{safe}_{counter}"


def find_duplicate_rule(
    rule_slug: str,
    yaml_text: str,
    library_root: Path = LIBRARY_ROOT,
) -> LibraryRule | None:
    """Check locally whether a rule with the same Sigma UUID or rule_slug already exists in the library."""
    meta = extract_yaml_metadata(yaml_text)
    sigma_id = meta["sigma_id"].lower()
    safe_slug = sanitize_slug(rule_slug, fallback="sigma_rule")

    for existing in load_library(library_root):
        if sigma_id and existing.sigma_id and existing.sigma_id.lower() == sigma_id:
            return existing
        if existing.rule_slug == safe_slug or existing.library_id == safe_slug:
            return existing
    return None


def save_library_fixture(
    library_id: str,
    attack_events: list[dict[str, Any]],
    benign_events: list[dict[str, Any]],
    library_root: Path = LIBRARY_ROOT,
) -> Path:
    """Save attack/benign regression fixtures for a library rule under `tests/<library_id>.json`."""
    safe_id = sanitize_slug(library_id, fallback="sigma_rule")
    path = _tests_dir(library_root) / f"{safe_id}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    fixture = DryRunFixture(attack_events=attack_events, benign_events=benign_events)
    path.write_text(fixture.model_dump_json(indent=2), encoding="utf-8")
    return path


def load_library_fixture(
    library_id: str,
    library_root: Path = LIBRARY_ROOT,
) -> DryRunFixture | None:
    """Load saved regression fixtures for a library rule if present."""
    safe_id = sanitize_slug(library_id, fallback="sigma_rule")
    path = _tests_dir(library_root) / f"{safe_id}.json"
    if not path.exists():
        return None
    try:
        return DryRunFixture.model_validate_json(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def promote_pack_rule_to_library(
    rule: SigmaRuleItem,
    source_campaign: str,
    status: str = "Draft",
    custom_tags: list[str] | None = None,
    notes: str = "",
    mode: str = "create",
    target_library_id: str | None = None,
    copy_fixture_from_campaign: bool = True,
    library_root: Path = LIBRARY_ROOT,
    output_root: Path = OUTPUT_ROOT,
) -> LibraryRule:
    """Promote a rule from a Detection pack into the Rule library (create, update existing, or copy)."""
    rules = load_library(library_root)
    existing_ids = {r.library_id for r in rules}
    normalized_yaml = normalize_sigma_yaml(rule.sigma_rule_yaml)
    meta = extract_yaml_metadata(normalized_yaml)
    safe_slug = sanitize_slug(rule.rule_slug, fallback="sigma_rule")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    status_clean = status if status in RULE_STATUSES else "Draft"
    tags_clean = normalize_tags(custom_tags)

    if mode == "update" and target_library_id:
        for idx, existing in enumerate(rules):
            if existing.library_id == target_library_id:
                merged_tags = list(dict.fromkeys(existing.custom_tags + tags_clean))
                new_history = list(existing.history)
                if existing.sigma_rule_yaml.strip() != normalized_yaml.strip():
                    new_history.insert(
                        0,
                        RuleRevision(
                            saved_at=existing.updated_at or now_str,
                            reason=f"Before update from {source_campaign or 'pack'}",
                            sigma_rule_yaml=existing.sigma_rule_yaml,
                        ),
                    )
                    new_history = new_history[:MAX_RULE_HISTORY]
                updated = existing.model_copy(
                    update={
                        "rule_slug": safe_slug,
                        "title": meta["title"],
                        "sigma_id": meta["sigma_id"],
                        "kill_chain_phase": rule.kill_chain_phase,
                        "mitre_technique": rule.mitre_technique,
                        "level": meta["level"],
                        "status": status_clean,
                        "custom_tags": merged_tags,
                        "notes": notes.strip() if notes.strip() else existing.notes,
                        "source_campaign": source_campaign or existing.source_campaign,
                        "hunt_hypothesis": rule.hunt_hypothesis,
                        "required_telemetry": list(rule.required_telemetry),
                        "false_positives": list(rule.false_positives),
                        "sigma_rule_yaml": normalized_yaml,
                        "history": new_history,
                        "updated_at": now_str,
                    }
                )
                rules[idx] = updated
                save_library(rules, library_root)
                remember_tags(merged_tags, library_root)
                if copy_fixture_from_campaign and source_campaign:
                    camp_fix = load_rule_fixture(source_campaign, rule.rule_slug, output_root=output_root)
                    if camp_fix is not None:
                        save_library_fixture(
                            updated.library_id,
                            camp_fix.attack_events,
                            camp_fix.benign_events,
                            library_root=library_root,
                        )
                return updated

    new_id = _unique_library_id(safe_slug, existing_ids)
    new_rule = LibraryRule(
        library_id=new_id,
        rule_slug=safe_slug,
        title=meta["title"],
        sigma_id=meta["sigma_id"],
        kill_chain_phase=rule.kill_chain_phase,
        mitre_technique=rule.mitre_technique,
        level=meta["level"],
        status=status_clean,
        custom_tags=tags_clean,
        notes=notes.strip(),
        source_campaign=source_campaign or "Manual",
        hunt_hypothesis=rule.hunt_hypothesis,
        required_telemetry=list(rule.required_telemetry),
        false_positives=list(rule.false_positives),
        sigma_rule_yaml=normalized_yaml,
        created_at=now_str,
        updated_at=now_str,
    )
    rules.insert(0, new_rule)
    save_library(rules, library_root)
    remember_tags(tags_clean, library_root)

    if copy_fixture_from_campaign and source_campaign:
        camp_fix = load_rule_fixture(source_campaign, rule.rule_slug, output_root=output_root)
        if camp_fix is not None:
            save_library_fixture(
                new_rule.library_id,
                camp_fix.attack_events,
                camp_fix.benign_events,
                library_root=library_root,
            )
    return new_rule


def import_yaml_to_library(
    raw_yaml: str,
    rule_slug: str | None = None,
    source_label: str = "Imported (.yml)",
    status: str = "Draft",
    custom_tags: list[str] | None = None,
    notes: str = "",
    library_root: Path = LIBRARY_ROOT,
) -> tuple[LibraryRule | None, str]:
    """Validate and import a raw Sigma YAML rule (uploaded `.yml` or written from scratch) into the library."""
    normalized = normalize_sigma_yaml(raw_yaml)
    if not normalized:
        return None, "Sigma YAML cannot be empty."

    is_valid, check_msg = validate_sigma_yaml(normalized)
    if not is_valid:
        return None, f"`sigma check` failed:\n{check_msg}"

    meta = extract_yaml_metadata(normalized)
    inferred_slug = sanitize_slug(rule_slug or meta["title"], fallback="custom_rule")
    rules = load_library(library_root)
    existing_ids = {r.library_id for r in rules}
    new_id = _unique_library_id(inferred_slug, existing_ids)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    new_rule = LibraryRule(
        library_id=new_id,
        rule_slug=inferred_slug,
        title=meta["title"],
        sigma_id=meta["sigma_id"],
        kill_chain_phase=meta["kill_chain_phase"],
        mitre_technique=meta["mitre_technique"],
        level=meta["level"],
        status=status if status in RULE_STATUSES else "Draft",
        custom_tags=normalize_tags(custom_tags),
        notes=notes.strip(),
        source_campaign=source_label,
        hunt_hypothesis=meta["description"] or f"Detects {meta['title']}.",
        required_telemetry=meta["required_telemetry"],
        false_positives=meta["false_positives"],
        sigma_rule_yaml=normalized,
        created_at=now_str,
        updated_at=now_str,
    )
    rules.insert(0, new_rule)
    save_library(rules, library_root)
    remember_tags(new_rule.custom_tags, library_root)
    return new_rule, "OK"


def update_library_rule(
    updated: LibraryRule,
    library_root: Path = LIBRARY_ROOT,
    revision_reason: str | None = None,
) -> LibraryRule:
    """Update an existing library rule in place, recording YAML revision history when content changes."""
    rules = load_library(library_root)
    normalized = normalize_sigma_yaml(updated.sigma_rule_yaml)
    meta = extract_yaml_metadata(normalized)
    clean_tags = normalize_tags(updated.custom_tags)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    existing_rule: LibraryRule | None = next((r for r in rules if r.library_id == updated.library_id), None)
    history_list = list(existing_rule.history) if existing_rule is not None else list(updated.history)
    if existing_rule is not None and existing_rule.sigma_rule_yaml.strip() != normalized.strip():
        history_list.insert(
            0,
            RuleRevision(
                saved_at=existing_rule.updated_at or now_str,
                reason=revision_reason or "Before YAML edit",
                sigma_rule_yaml=existing_rule.sigma_rule_yaml,
            ),
        )
        history_list = history_list[:MAX_RULE_HISTORY]

    refreshed = updated.model_copy(
        update={
            "title": meta["title"],
            "sigma_id": meta["sigma_id"],
            "level": meta["level"],
            "custom_tags": clean_tags,
            "sigma_rule_yaml": normalized,
            "history": history_list,
            "updated_at": now_str,
        }
    )

    replaced = False
    for idx, item in enumerate(rules):
        if item.library_id == refreshed.library_id:
            rules[idx] = refreshed
            replaced = True
            break
    if not replaced:
        rules.insert(0, refreshed)

    save_library(rules, library_root)
    remember_tags(clean_tags, library_root)
    return refreshed


def restore_library_rule_revision(
    library_id: str,
    revision_index: int,
    library_root: Path = LIBRARY_ROOT,
) -> tuple[LibraryRule | None, str]:
    """Restore a saved YAML snapshot from a rule's revision history (saving current YAML to history first)."""
    rules = load_library(library_root)
    target = next((r for r in rules if r.library_id == library_id), None)
    if target is None:
        return None, f"Rule `{library_id}` was not found."
    if revision_index < 0 or revision_index >= len(target.history):
        return None, "Selected revision index is out of range."

    chosen = target.history[revision_index]
    restored_yaml = normalize_sigma_yaml(chosen.sigma_rule_yaml)
    is_valid, check_msg = validate_sigma_yaml(restored_yaml)
    if not is_valid:
        return None, f"Historical revision failed `sigma check`:\n{check_msg}"

    updated = update_library_rule(
        target.model_copy(update={"sigma_rule_yaml": restored_yaml}),
        library_root=library_root,
        revision_reason=f"Before restoring {chosen.saved_at}",
    )
    return updated, "OK"


def bulk_update_library_rules(
    library_ids: list[str],
    *,
    status: str | None = None,
    add_tags: list[str] | None = None,
    remove_tags: list[str] | None = None,
    library_root: Path = LIBRARY_ROOT,
) -> int:
    """Batch-update lifecycle status and/or custom tags across multiple library rules in one atomic save."""
    id_set = set(library_ids)
    if not id_set:
        return 0

    clean_add = normalize_tags(add_tags)
    clean_remove = set(normalize_tags(remove_tags))
    valid_status = status if (status and status in RULE_STATUSES) else None
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    rules = load_library(library_root)
    updated_count = 0
    for idx, rule in enumerate(rules):
        if rule.library_id not in id_set:
            continue
        changes: dict[str, Any] = {}
        if valid_status and rule.status != valid_status:
            changes["status"] = valid_status
        if clean_add or clean_remove:
            new_tags = [t for t in rule.custom_tags if t not in clean_remove]
            for t in clean_add:
                if t not in new_tags:
                    new_tags.append(t)
            if new_tags != rule.custom_tags:
                changes["custom_tags"] = new_tags
        if changes:
            changes["updated_at"] = now_str
            rules[idx] = rule.model_copy(update=changes)
            updated_count += 1

    if updated_count:
        save_library(rules, library_root)
        if clean_add:
            remember_tags(clean_add, library_root)
    return updated_count


def bulk_delete_library_rules(
    library_ids: list[str],
    library_root: Path = LIBRARY_ROOT,
) -> int:
    """Batch-delete multiple rules along with their standalone YAML files and saved fixtures."""
    id_set = set(library_ids)
    if not id_set:
        return 0
    existing = load_library(library_root)
    remaining = [r for r in existing if r.library_id not in id_set]
    removed = len(existing) - len(remaining)
    if removed:
        save_library(remaining, library_root)
        for lid in id_set:
            (_rules_dir(library_root) / f"{lid}.yml").unlink(missing_ok=True)
            (_tests_dir(library_root) / f"{lid}.json").unlink(missing_ok=True)
    return removed


def delete_library_rule(library_id: str, library_root: Path = LIBRARY_ROOT) -> None:
    """Remove a rule and its saved regression fixture from the Rule library."""
    rules = [r for r in load_library(library_root) if r.library_id != library_id]
    save_library(rules, library_root)
    (_rules_dir(library_root) / f"{library_id}.yml").unlink(missing_ok=True)
    (_tests_dir(library_root) / f"{library_id}.json").unlink(missing_ok=True)


def filter_library_rules(
    rules: list[LibraryRule],
    query: str = "",
    phases: list[str] | None = None,
    statuses: list[str] | None = None,
    levels: list[str] | None = None,
    tags: list[str] | None = None,
) -> list[LibraryRule]:
    """Filter library rules locally by text search, kill-chain phase, status, severity, and custom tags."""
    q = (query or "").strip().lower()
    phase_set = {p.lower() for p in (phases or [])}
    status_set = {s.lower() for s in (statuses or [])}
    level_set = {lv.lower() for lv in (levels or [])}
    tag_set = {t.lower() for t in (tags or [])}

    out: list[LibraryRule] = []
    for r in rules:
        if phase_set and r.kill_chain_phase.lower() not in phase_set:
            continue
        if status_set and r.status.lower() not in status_set:
            continue
        if level_set and r.level.lower() not in level_set:
            continue
        if tag_set and not tag_set.intersection({t.lower() for t in r.custom_tags}):
            continue
        if q:
            haystack = " ".join(
                [
                    r.library_id,
                    r.rule_slug,
                    r.title,
                    r.kill_chain_phase,
                    r.mitre_technique,
                    r.source_campaign,
                    r.notes,
                    r.hunt_hypothesis,
                    " ".join(r.custom_tags),
                    r.sigma_rule_yaml,
                ]
            ).lower()
            if q not in haystack:
                continue
        out.append(r)
    return out


def run_all_library_regression_tests(
    rules: list[LibraryRule],
    library_root: Path = LIBRARY_ROOT,
) -> dict[str, Any]:
    """Run all saved local pySigma AST regression fixtures across a list of library rules (zero API cost)."""
    passed = 0
    failed = 0
    no_fixture = 0
    rows: list[dict[str, Any]] = []

    for rule in rules:
        fixture = load_library_fixture(rule.library_id, library_root=library_root)
        if fixture is None or (not fixture.attack_events and not fixture.benign_events):
            no_fixture += 1
            rows.append(
                {
                    "Rule": rule.title,
                    "Status": rule.status,
                    "Result": "No fixture",
                    "Details": "Save a dry-run fixture to enable regression checks",
                }
            )
            continue

        res = run_rule_regression_tests(rule.sigma_rule_yaml, fixture)
        if res["passed"]:
            passed += 1
            rows.append(
                {
                    "Rule": rule.title,
                    "Status": rule.status,
                    "Result": "Pass",
                    "Details": (
                        f"{res['attack_passed']}/{res['attack_total']} attack · "
                        f"{res['benign_passed']}/{res['benign_total']} benign"
                    ),
                }
            )
        else:
            failed += 1
            rows.append(
                {
                    "Rule": rule.title,
                    "Status": rule.status,
                    "Result": "Fail",
                    "Details": " | ".join(res["failures"]),
                }
            )

    return {
        "passed": passed,
        "failed": failed,
        "no_fixture": no_fixture,
        "total": len(rules),
        "rows": rows,
    }


def build_library_navigator_layer(
    rules: list[LibraryRule],
    layer_name: str = "Strata Rule Library Coverage",
) -> str:
    """Build a MITRE ATT&CK Navigator v4.5 JSON heatmap for a curated/filtered set of library rules."""
    buckets: dict[tuple[str, str | None], dict[str, Any]] = {}

    for rule in rules:
        match = re.search(r"T\d{4}(?:\.\d{3})?", rule.mitre_technique, flags=re.IGNORECASE)
        if not match:
            match = re.search(r"attack\.(t\d{4}(?:\.\d{3})?)", rule.sigma_rule_yaml, flags=re.IGNORECASE)
        if not match:
            continue
        tech_id = (match.group(1) if match.lastindex else match.group(0)).upper()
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
        buckets[key]["comments"].append(f"[{rule.status}] {rule.library_id}.yml")
        buckets[key]["metadata"].append({"name": rule.status, "value": f"{rule.library_id}.yml"})

    max_score = max((b["score"] for b in buckets.values()), default=1)
    techniques = []
    for entry in buckets.values():
        comments = entry.pop("comments")
        entry["comment"] = f"Covered by {entry['score']} library rule(s): " + "; ".join(comments)
        techniques.append(entry)

    layer = {
        "name": f"{layer_name} ({len(rules)} rules)",
        "versions": {"attack": "18", "navigator": "5.2.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "MITRE ATT&CK detection coverage exported from Strata Rule Library.",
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
            {"label": "1 Library Rule", "color": "#ffe766"},
            {"label": f"{max(1, max_score)}+ Library Rules", "color": "#e6550d"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#205b8f",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }
    return json.dumps(layer, indent=2)


def build_library_zip_bundle(
    rules: list[LibraryRule],
    target_siem: str,
    pipeline: str,
    query_compiler: Callable[[str, str, str], str] = convert_sigma_yaml,
) -> bytes:
    """Export a filtered set of library rules, compiled SIEM queries, Markdown catalog, and Navigator JSON."""
    buf = io.BytesIO()
    md_sections = [
        f"# Strata Rule Library Export ({len(rules)} rules)",
        f"- **Exported:** {datetime.now().strftime('%Y-%m-%d %H:%M')}",
        f"- **Target SIEM:** `{target_siem}` (Pipeline: `{pipeline}`)\n",
    ]

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for idx, rule in enumerate(rules, start=1):
            filename = f"{rule.library_id}.yml"
            compiled = query_compiler(rule.sigma_rule_yaml, target_siem, pipeline)
            zf.writestr(f"rules/{filename}", rule.sigma_rule_yaml)
            zf.writestr(f"queries/{rule.library_id}_{target_siem}.txt", compiled)

            tags_str = ", ".join(f"`{t}`" for t in rule.custom_tags) if rule.custom_tags else "None"
            notes_md = f"\n**Analyst Notes:** {rule.notes}\n" if rule.notes else ""
            md_sections.append(
                f"---\n## {idx}. {rule.title} (`{rule.status}` · `{rule.level}`)\n"
                f"- **Phase:** {rule.kill_chain_phase} | **Technique:** {rule.mitre_technique}\n"
                f"- **Source:** `{rule.source_campaign}` | **Custom Tags:** {tags_str}\n"
                f"{notes_md}\n"
                f"### Sigma Rule (`{filename}`)\n```yaml\n{rule.sigma_rule_yaml}\n```\n\n"
                f"### Compiled Query (`{target_siem}`)\n```text\n{compiled}\n```\n"
            )

        zf.writestr("library_export_report.md", "\n".join(md_sections))
        zf.writestr("strata_library_navigator_layer.json", build_library_navigator_layer(rules))

    return buf.getvalue()


_STANDALONE_CI_REGRESSION_SCRIPT = '''"""Standalone pySigma AST regression runner exported by Strata.

Runs all saved JSON fixtures under `tests/<rule_id>.json` against `rules/<rule_id>.yml`.
Exit code 0 if all attack events trigger and all benign events stay clean; exit code 1 otherwise.
"""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any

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


def _flatten(event: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    flat: dict[str, Any] = {}
    for k, v in event.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            flat.update(_flatten(v, key))
        else:
            flat[key] = v
            flat[key.lower()] = v
    return flat


def _sigma_str_to_regex(val: SigmaString) -> str:
    parts: list[str] = []
    for item in val.s:
        if item == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif item == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            parts.append(re.escape(str(item)))
    return "^" + "".join(parts) + "$"


def _match_val(expected: Any, actual: Any, flat_event: dict[str, Any]) -> bool:
    if isinstance(actual, list):
        return any(_match_val(expected, item, flat_event) for item in actual)
    if isinstance(expected, SigmaExists):
        return (actual is not None) == bool(expected.exists)
    if isinstance(expected, SigmaNull):
        return actual is None
    if isinstance(expected, SigmaFieldReference):
        ref = flat_event.get(expected.field, flat_event.get(expected.field.lower()))
        if actual is None or ref is None:
            return False
        return str(actual).lower() == str(ref).lower()
    if actual is None:
        return False
    if isinstance(expected, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(str(actual).strip()) in ipaddress.ip_network(expected.cidr, strict=False)
        except ValueError:
            return False
    if isinstance(expected, SigmaCasedString):
        return bool(re.match(_sigma_str_to_regex(expected), str(actual), flags=re.DOTALL))
    if isinstance(expected, SigmaString):
        return bool(re.match(_sigma_str_to_regex(expected), str(actual), flags=re.IGNORECASE | re.DOTALL))
    if isinstance(expected, SigmaRegularExpression):
        flags = re.DOTALL
        if "i" in (expected.flag_chars or set()):
            flags |= re.IGNORECASE
        if "m" in (expected.flag_chars or set()):
            flags |= re.MULTILINE
        return bool(re.search(expected.regexp, str(actual), flags=flags))
    if isinstance(expected, SigmaCompareExpression):
        try:
            a_num, e_num = float(actual), float(expected.number.number)
        except (TypeError, ValueError):
            return False
        op = expected.op
        return (
            (op == CompareOperators.LT and a_num < e_num)
            or (op == CompareOperators.LTE and a_num <= e_num)
            or (op == CompareOperators.GT and a_num > e_num)
            or (op == CompareOperators.GTE and a_num >= e_num)
        )
    if isinstance(expected, SigmaNumber):
        try:
            return float(actual) == float(expected.number)
        except (TypeError, ValueError):
            return False
    if isinstance(expected, SigmaBool):
        return str(actual).lower() == str(expected.boolean).lower()
    return str(expected).lower() == str(actual).lower()


def _eval_node(node: Any, flat_event: dict[str, Any]) -> bool:
    if isinstance(node, ConditionAND):
        return all(_eval_node(arg, flat_event) for arg in node.args)
    if isinstance(node, ConditionOR):
        return any(_eval_node(arg, flat_event) for arg in node.args)
    if isinstance(node, ConditionNOT):
        return not _eval_node(node.args[0], flat_event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        actual = flat_event.get(node.field, flat_event.get(node.field.lower()))
        return _match_val(node.value, actual, flat_event)
    if isinstance(node, ConditionValueExpression):
        return any(_match_val(node.value, v, flat_event) for v in flat_event.values())
    return False


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    rules_dir = root / "rules"
    tests_dir = root / "tests"
    fixtures = sorted(tests_dir.glob("*.json")) if tests_dir.exists() else []
    if not fixtures:
        print("No regression fixtures found under tests/. Skipping fixture checks.")
        return 0

    failures = 0
    for fix_path in fixtures:
        rule_path = rules_dir / f"{fix_path.stem}.yml"
        if not rule_path.exists():
            print(f"[SKIP] No matching rule file for fixture {fix_path.name}")
            continue

        rule = SigmaRule.from_yaml(rule_path.read_text(encoding="utf-8"))
        ast_root = rule.detection.parsed_condition[0].parsed
        data = json.loads(fix_path.read_text(encoding="utf-8"))
        rule_ok = True

        for idx, ev in enumerate(data.get("attack_events", []), start=1):
            if not _eval_node(ast_root, _flatten(ev)):
                print(f"[FAIL] {rule_path.name}: attack_event #{idx} did NOT trigger.")
                rule_ok = False
        for idx, ev in enumerate(data.get("benign_events", []), start=1):
            if _eval_node(ast_root, _flatten(ev)):
                print(f"[FAIL] {rule_path.name}: benign_event #{idx} triggered a false positive.")
                rule_ok = False

        if rule_ok:
            print(
                f"[PASS] {rule_path.name} "
                f"({len(data.get('attack_events', []))} attack, {len(data.get('benign_events', []))} benign)"
            )
        else:
            failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
'''

_GITHUB_SIGMA_CI_WORKFLOW = """name: Sigma Detection-as-Code CI

on:
  push:
    branches: [main, master]
  pull_request:

jobs:
  validate-and-test:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout detection repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install Sigma CLI & pySigma dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -r requirements-ci.txt

      - name: Validate Sigma rule schema (sigma check)
        run: sigma check --fail-on-error rules/

      - name: Run pySigma AST regression fixtures
        run: python scripts/run_regression.py
"""

_CI_REQUIREMENTS_TXT = """sigma-cli>=4.1.2
pySigma>=2.4.0
PyYAML>=6.0.4
pySigma-backend-elasticsearch>=2.2.0
pysigma-backend-splunk>=3.1.0
pysigma-pipeline-sysmon>=3.0.0
pysigma-pipeline-windows>=3.0.0
"""

_EXPORT_REPO_GITIGNORE = """__pycache__/
*.py[cod]
.venv/
venv/
.DS_Store
Thumbs.db
"""


def build_git_ci_repo_bundle(
    rules: list[LibraryRule],
    siem_targets: list[str],
    query_compiler: Callable[[str, str, str], str] = convert_sigma_yaml,
    library_root: Path = LIBRARY_ROOT,
    repo_name: str = "strata-detections",
) -> bytes:
    """Export a push-ready Detection-as-Code Git repository ZIP with GitHub Actions CI & regression runner."""
    clean_targets = [t.strip() for t in (siem_targets or ["lucene"]) if t.strip()]
    if not clean_targets:
        clean_targets = ["lucene"]

    target_pipelines: dict[str, str] = {}
    for target in clean_targets:
        compat = list_compatible_pipelines(target)
        target_pipelines[target] = default_pipeline_for_target(target, compat)

    buf = io.BytesIO()
    fixture_count = 0
    catalog_rows: list[str] = [
        "| Rule | Status | Phase | MITRE Technique | Severity | Tags | Fixture |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rule in rules:
            zf.writestr(f"rules/{rule.library_id}.yml", rule.sigma_rule_yaml)

            fix = load_library_fixture(rule.library_id, library_root=library_root)
            has_fix = fix is not None and bool(fix.attack_events or fix.benign_events)
            if has_fix and fix is not None:
                fixture_count += 1
                zf.writestr(f"tests/{rule.library_id}.json", fix.model_dump_json(indent=2))

            for target in clean_targets:
                pipe = target_pipelines[target]
                compiled = query_compiler(rule.sigma_rule_yaml, target, pipe)
                zf.writestr(f"queries/{target}/{rule.library_id}_{target}.txt", compiled)

            tags_str = ", ".join(f"`{t}`" for t in rule.custom_tags) if rule.custom_tags else "—"
            fix_badge = (
                f"{len(fix.attack_events)} atk / {len(fix.benign_events)} ben"
                if (has_fix and fix is not None)
                else "—"
            )
            catalog_rows.append(
                f"| `{rule.library_id}.yml` — {rule.title} | `{rule.status}` | {rule.kill_chain_phase} | "
                f"{rule.mitre_technique} | `{rule.level}` | {tags_str} | {fix_badge} |"
            )

        targets_md = ", ".join(f"`{t}` (`{target_pipelines[t]}`)" for t in clean_targets)
        readme_md = (
            f"# {repo_name}\n\n"
            f"Detection-as-Code Sigma repository exported from **Strata** on {datetime.now().strftime('%Y-%m-%d %H:%M')}.\n\n"
            f"- **Rules:** {len(rules)}\n"
            f"- **Saved Regression Fixtures:** {fixture_count}\n"
            f"- **Pre-compiled SIEM Targets:** {targets_md}\n\n"
            "## Repository Layout\n\n"
            "```text\n"
            "rules/                        # Validated Sigma YAML rules\n"
            "tests/                        # Attack & benign dry-run regression fixtures\n"
            "queries/<siem>/               # Pre-compiled SIEM queries\n"
            "scripts/run_regression.py     # Standalone local & CI pySigma AST test runner\n"
            ".github/workflows/sigma-ci.yml # GitHub Actions CI (sigma check + regression tests)\n"
            "attack_navigator_layer.json   # MITRE ATT&CK Navigator v4.5 heatmap\n"
            "```\n\n"
            "## Quick Local Validation\n\n"
            "```bash\n"
            "pip install -r requirements-ci.txt\n"
            "sigma check --fail-on-error rules/\n"
            "python scripts/run_regression.py\n"
            "```\n\n"
            "## Rule Catalog\n\n"
            + "\n".join(catalog_rows)
            + "\n"
        )

        zf.writestr("README.md", readme_md)
        zf.writestr(".gitignore", _EXPORT_REPO_GITIGNORE)
        zf.writestr("requirements-ci.txt", _CI_REQUIREMENTS_TXT)
        zf.writestr("scripts/run_regression.py", _STANDALONE_CI_REGRESSION_SCRIPT)
        zf.writestr(".github/workflows/sigma-ci.yml", _GITHUB_SIGMA_CI_WORKFLOW)
        zf.writestr("attack_navigator_layer.json", build_library_navigator_layer(rules, layer_name=repo_name))

    return buf.getvalue()
