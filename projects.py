"""Project-based CTI workspace management: multi-source storage, IOC pooling, prompt composition, and Smart Append."""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

import dry_run
import intel_enrichment
import sigma_engine


def get_project_display_name(pkg: sigma_engine.DetectionPackage) -> str:
    """Return human-readable project name, falling back gracefully to a formatted campaign_slug."""
    if getattr(pkg, "project_name", "").strip():
        return pkg.project_name.strip()
    return pkg.campaign_slug.replace("_", " ").replace("-", " ").title()


def _unique_project_slug(base_slug: str, output_root: Path) -> str:
    safe = sigma_engine.sanitize_slug(base_slug, fallback="project")
    if not (output_root / safe).exists():
        return safe
    idx = 2
    while (output_root / f"{safe}_{idx}").exists():
        idx += 1
    return f"{safe}_{idx}"


def create_project(
    name: str,
    description: str = "",
    output_root: Path = sigma_engine.OUTPUT_ROOT,
) -> sigma_engine.DetectionPackage:
    """Create and persist a new empty Detection Engineering Project under `output/<project_slug>/`."""
    clean_name = (name or "").strip() or "Untitled Investigation"
    slug = _unique_project_slug(clean_name, output_root)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    pkg = sigma_engine.DetectionPackage(
        campaign_slug=slug,
        project_name=clean_name,
        project_description=(description or "").strip(),
        campaign_summary=(description or "").strip(),
        created_at=now_str,
        updated_at=now_str,
        source_label=f"Project: {clean_name}",
        sources=[],
        rules=[],
    )
    sigma_engine.save_package_to_disk(pkg, output_root=output_root)
    return pkg


def add_project_source(
    pkg: sigma_engine.DetectionPackage,
    *,
    title: str,
    source_type: str,
    content: str,
    origin: str = "",
    output_root: Path = sigma_engine.OUTPUT_ROOT,
) -> sigma_engine.ProjectSource:
    """Append a CTI source (URL, PDF, text file, pasted note, or sample) to a project and persist."""
    src = sigma_engine.ProjectSource(
        source_id=f"src_{uuid.uuid4().hex[:8]}",
        title=(title or "CTI Source").strip()[:120],
        source_type=source_type,
        origin=(origin or title or "").strip(),
        content=content.strip(),
        included=True,
        added_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
    )
    pkg.sources.append(src)
    if not pkg.source_label or pkg.source_label.startswith("Project:"):
        pkg.source_label = src.title
    sigma_engine.save_package_to_disk(pkg, output_root=output_root)
    return src


def update_project_source(
    pkg: sigma_engine.DetectionPackage,
    source_id: str,
    *,
    title: str | None = None,
    content: str | None = None,
    included: bool | None = None,
    output_root: Path = sigma_engine.OUTPUT_ROOT,
) -> bool:
    """Update a source's title, trimmed content, or inclusion toggle and persist."""
    for src in pkg.sources:
        if src.source_id == source_id:
            if title is not None:
                src.title = title.strip() or src.title
            if content is not None:
                src.content = content
            if included is not None:
                src.included = included
            sigma_engine.save_package_to_disk(pkg, output_root=output_root)
            return True
    return False


def remove_project_source(
    pkg: sigma_engine.DetectionPackage,
    source_id: str,
    output_root: Path = sigma_engine.OUTPUT_ROOT,
) -> bool:
    """Delete a CTI source from a project and persist."""
    before = len(pkg.sources)
    pkg.sources = [s for s in pkg.sources if s.source_id != source_id]
    if len(pkg.sources) != before:
        sigma_engine.save_package_to_disk(pkg, output_root=output_root)
        return True
    return False


def pool_project_iocs(pkg: sigma_engine.DetectionPackage) -> dict[str, Any]:
    """Pool and deduplicate all CVEs, hashes, IPs, domains, and URLs across every source + saved intel in a project."""
    buckets: dict[str, list[str]] = {
        "cves": [],
        "sha256": [],
        "sha1": [],
        "md5": [],
        "ipv4": [],
        "domains": [],
        "urls": [],
    }
    provenance: dict[str, list[str]] = {}

    def _add(bucket_key: str, value: str, source_name: str) -> None:
        if value not in buckets[bucket_key]:
            buckets[bucket_key].append(value)
        src_list = provenance.setdefault(value, [])
        if source_name and source_name not in src_list:
            src_list.append(source_name)

    for src in getattr(pkg, "sources", []) or []:
        extracted = intel_enrichment.extract_iocs(src.content)
        for key in buckets:
            for val in extracted.get(key, []):
                _add(key, val, src.title)

    # Also include any previously enriched/manual CVEs & IOCs saved on the project
    for cve_rec in getattr(pkg, "enriched_cves", []) or []:
        cid = str(cve_rec.get("cve_id") or "").upper().strip()
        if cid:
            _add("cves", cid, "Saved intel")

    for ioc_rec in getattr(pkg, "enriched_iocs", []) or []:
        ind = str(ioc_rec.get("indicator") or "").strip()
        kind = str(ioc_rec.get("ioc_type") or intel_enrichment.classify_indicator(ind)).lower()
        if not ind:
            continue
        key_map = {
            "sha256": "sha256",
            "sha1": "sha1",
            "md5": "md5",
            "ipv4": "ipv4",
            "domain": "domains",
            "url": "urls",
        }
        b_key = key_map.get(kind)
        if b_key:
            _add(b_key, ind, "Saved intel")

    inspectable: list[tuple[str, str, str]] = []
    for key, kind in (
        ("sha256", "sha256"),
        ("sha1", "sha1"),
        ("md5", "md5"),
        ("ipv4", "ipv4"),
        ("domains", "domain"),
        ("urls", "url"),
    ):
        for val in buckets[key]:
            inspectable.append((val, kind, ", ".join(provenance.get(val, ["Project"]))))

    return {
        "buckets": buckets,
        "provenance": provenance,
        "inspectable": inspectable,
        "total_cves": len(buckets["cves"]),
        "total_iocs": len(inspectable),
    }


def compose_project_cti_prompt(pkg: sigma_engine.DetectionPackage) -> tuple[str, int]:
    """Combine checked project CTI sources (+ optional enriched intel context) into one clean Gemini prompt."""
    included_sources = [s for s in (getattr(pkg, "sources", []) or []) if s.included and s.content.strip()]
    sections: list[str] = []
    for idx, src in enumerate(included_sources, start=1):
        sections.append(
            f"=== CTI SOURCE {idx}: {src.title} ({src.source_type.upper()}) ===\n{src.content.strip()}"
        )

    if getattr(pkg, "include_intel_in_prompt", True):
        intel_lines: list[str] = []
        for cve in getattr(pkg, "enriched_cves", []) or []:
            if cve.get("in_kev"):
                intel_lines.append(
                    f"- CISA KEV Exploited CVE: {cve.get('cve_id')} "
                    f"({cve.get('vendor', '—')} {cve.get('product', '—')} — {cve.get('name', '—')}, "
                    f"Ransomware: {cve.get('ransomware_use', 'Unknown')})"
                )
        for row in getattr(pkg, "enriched_iocs", []) or []:
            parts = [f"[{str(row.get('ioc_type', '')).upper()}] {row.get('indicator', '')}"]
            if row.get("vt_score") and row["vt_score"] not in {"—", "Skipped (VT cap)"}:
                parts.append(f"VT={row['vt_score']} ({row.get('vt_verdict', '')})")
            if row.get("abusech") and row["abusech"] != "—":
                parts.append(f"Abuse.ch={row['abusech']}")
            if row.get("original_filename") and row["original_filename"] != "—":
                parts.append(f"PE OriginalFileName={row['original_filename']}")
            if len(parts) > 1:
                intel_lines.append("- " + " | ".join(parts))
        if intel_lines:
            sections.append(
                "=== ENRICHED THREAT INTEL CONTEXT (CISA KEV / VIRUSTOTAL / ABUSE.CH) ===\n"
                + "\n".join(intel_lines)
            )

    combined = "\n\n".join(sections)
    return combined, len(included_sources)


def merge_generated_rules_into_project(
    project: sigma_engine.DetectionPackage,
    generated_pkg: sigma_engine.DetectionPackage,
    *,
    mode: str = "append",
    output_root: Path = sigma_engine.OUTPUT_ROOT,
) -> tuple[sigma_engine.DetectionPackage, int]:
    """Merge newly generated validated rules into an existing project (Smart Append or Replace) and save."""
    if mode == "replace" or not project.rules:
        project.rules = list(generated_pkg.rules)
        added_count = len(generated_pkg.rules)
    else:
        existing_slugs = {r.rule_slug for r in project.rules}
        new_rules: list[sigma_engine.SigmaRuleItem] = []
        for rule in generated_pkg.rules:
            slug = sigma_engine.sanitize_slug(rule.rule_slug, fallback="sigma_rule")
            if slug in existing_slugs:
                n = 2
                while f"{slug}_{n}" in existing_slugs:
                    n += 1
                slug = f"{slug}_{n}"
            existing_slugs.add(slug)
            new_rules.append(rule.model_copy(update={"rule_slug": slug}))
        project.rules.extend(new_rules)
        added_count = len(new_rules)

    if generated_pkg.campaign_summary:
        if mode == "replace" or not project.campaign_summary or project.campaign_summary == project.project_description:
            project.campaign_summary = generated_pkg.campaign_summary
        elif generated_pkg.campaign_summary not in project.campaign_summary:
            project.campaign_summary = f"{project.campaign_summary}\n\n{generated_pkg.campaign_summary}"

    if generated_pkg.model_used:
        project.model_used = generated_pkg.model_used

    sigma_engine.save_package_to_disk(project, output_root=output_root)
    return project, added_count


def count_project_fixtures(pkg: sigma_engine.DetectionPackage, output_root: Path = sigma_engine.OUTPUT_ROOT) -> int:
    """Count how many rules in a project currently have saved regression fixtures."""
    return sum(
        1
        for r in pkg.rules
        if dry_run.load_rule_fixture(pkg.campaign_slug, r.rule_slug, output_root=output_root) is not None
    )
