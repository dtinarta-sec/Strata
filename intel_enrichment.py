"""Threat intelligence enrichment: local IOC/CVE extraction, CISA KEV, VirusTotal v3, and Abuse.ch."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import yaml
from dotenv import load_dotenv

load_dotenv()

CACHE_ROOT = Path("output") / ".intel_cache"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
VT_API_BASE = "https://www.virustotal.com/api/v3"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/api/v1/url/"
SIGMAHQ_TREE_URL = "https://api.github.com/repos/SigmaHQ/sigma/git/trees/master?recursive=1"
SIGMAHQ_GITHUB_BLOB_BASE = "https://github.com/SigmaHQ/sigma/blob/master/"
SIGMAHQ_RAW_BASE = "https://raw.githubusercontent.com/SigmaHQ/sigma/master/"
ATOMIC_RAW_BASE = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/"
ATOMIC_GITHUB_BASE = "https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/"

# Reverse ATT&CK v20.1 -> Atomic Red Team folder IDs (for techniques renamed in v20.1)
_ATOMIC_LEGACY_FALLBACK: dict[str, str] = {
    "T1685": "T1562.001",
    "T1685.001": "T1562.002",
    "T1685.002": "T1562.008",
    "T1685.004": "T1562.012",
    "T1685.005": "T1070.001",
    "T1685.006": "T1070.002",
    "T1686": "T1562.004",
    "T1686.001": "T1562.007",
    "T1688": "T1562.009",
    "T1689": "T1562.010",
    "T1690": "T1562.003",
}

IOC_HUNT_FORMATS: list[str] = ["lucene", "esql", "splunk", "kql"]

_SIGMAHQ_STOPWORDS = {
    "win", "windows", "linux", "macos", "proc", "process", "creation", "file", "event",
    "net", "network", "connection", "registry", "sysmon", "security", "audit", "rule",
    "suspicious", "potential", "possible", "detected", "detection", "execution", "via",
    "using", "from", "with", "over", "into", "local", "remote", "system", "host",
    "activity", "behavior", "technique", "attack", "malicious", "unknown", "generic",
    "tool", "utility", "command", "line", "script", "bulk", "cloud", "storage",
}

DEFAULT_TIMEOUT = 15
DEFAULT_CACHE_TTL_SEC = 24 * 3600

# Common non-domain file extensions to ignore when scanning free-form CTI text for domains
_NON_DOMAIN_EXTENSIONS = {
    "exe", "dll", "sys", "msi", "lnk", "ps1", "bat", "cmd", "vbs", "vbe", "js", "jse",
    "hta", "scr", "cpl", "ocx", "drv", "bin", "dat", "tmp", "log", "txt", "md", "yml",
    "yaml", "json", "xml", "csv", "ini", "cfg", "conf", "pdf", "doc", "docx", "xls",
    "xlsx", "ppt", "pptx", "rtf", "zip", "rar", "7z", "tar", "gz", "iso", "img", "vhd",
    "py", "pyc", "sh", "rb", "pl", "go", "rs", "cpp", "h", "cs", "java", "jar", "class",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "mp4", "wav", "evtx", "pcap",
}


def get_vt_api_key() -> str:
    """Return the configured VirusTotal API key from environment/.env."""
    load_dotenv(override=False)
    return os.getenv("VT_API_KEY", "").strip()


def get_abusech_api_key() -> str:
    """Return the configured Abuse.ch Auth-Key from environment/.env."""
    load_dotenv(override=False)
    return os.getenv("ABUSECH_API_KEY", "").strip()


def refang_text(text: str) -> str:
    """Convert common defanged CTI indicators back into canonical form."""
    s = re.sub(r"\bhxxps://", "https://", text, flags=re.IGNORECASE)
    s = re.sub(r"\bhxxp://", "http://", s, flags=re.IGNORECASE)
    s = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", s)
    s = re.sub(r"\[:\]|\(:\)", ":", s)
    return s


def classify_indicator(indicator: str) -> str:
    """Classify a single user-entered indicator into sha256, sha1, md5, url, ipv4, cve, or domain."""
    cleaned = refang_text(indicator).strip()
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", cleaned, flags=re.IGNORECASE):
        return "cve"
    if re.fullmatch(r"[A-Fa-f0-9]{64}", cleaned):
        return "sha256"
    if re.fullmatch(r"[A-Fa-f0-9]{40}", cleaned):
        return "sha1"
    if re.fullmatch(r"[A-Fa-f0-9]{32}", cleaned):
        return "md5"
    if re.match(r"^https?://", cleaned, flags=re.IGNORECASE):
        return "url"
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.version == 4:
            return "ipv4"
    except ValueError:
        pass
    if re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}", cleaned):
        return "domain"
    return "unknown"


def extract_iocs(text: str) -> dict[str, list[str]]:
    """Extract deduplicated CVEs, hashes, public IPv4s, domains, and URLs from CTI text."""
    refanged = refang_text(text or "")

    cves = sorted({m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", refanged, flags=re.IGNORECASE)})

    sha256_list = list(dict.fromkeys(m.lower() for m in re.findall(r"\b[A-Fa-f0-9]{64}\b", refanged)))
    sha256_joined = " ".join(sha256_list)

    sha1_list = list(
        dict.fromkeys(
            m.lower()
            for m in re.findall(r"\b[A-Fa-f0-9]{40}\b", refanged)
            if m.lower() not in sha256_joined
        )
    )
    longer_joined = sha256_joined + " " + " ".join(sha1_list)

    md5_list = list(
        dict.fromkeys(
            m.lower()
            for m in re.findall(r"\b[A-Fa-f0-9]{32}\b", refanged)
            if m.lower() not in longer_joined
        )
    )

    urls = list(
        dict.fromkeys(
            u.rstrip(".,);:]'\"")
            for u in re.findall(r"https?://[^\s<>\"'`]+", refanged, flags=re.IGNORECASE)
        )
    )

    ipv4_list: list[str] = []
    seen_ips: set[str] = set()
    for candidate in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", refanged):
        if candidate in seen_ips:
            continue
        try:
            ip_obj = ipaddress.ip_address(candidate)
            if ip_obj.is_global:
                seen_ips.add(candidate)
                ipv4_list.append(candidate)
        except ValueError:
            continue

    domains: list[str] = []
    seen_domains: set[str] = set()
    for candidate in re.findall(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b", refanged):
        lower = candidate.lower()
        tld = lower.rsplit(".", 1)[-1]
        if tld in _NON_DOMAIN_EXTENSIONS or lower in seen_domains:
            continue
        # Skip pure numeric-like false matches
        if lower.replace(".", "").isdigit():
            continue
        seen_domains.add(lower)
        domains.append(lower)

    return {
        "cves": cves,
        "sha256": sha256_list,
        "sha1": sha1_list,
        "md5": md5_list,
        "ipv4": ipv4_list,
        "domains": domains,
        "urls": urls,
    }


def _cache_file(provider: str, key: str, cache_root: Path = CACHE_ROOT) -> Path:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
    return cache_root / f"{provider}_{digest}.json"


def _read_cache(provider: str, key: str, ttl_sec: int = DEFAULT_CACHE_TTL_SEC, cache_root: Path = CACHE_ROOT) -> Any | None:
    path = _cache_file(provider, key, cache_root)
    if not path.exists():
        return None
    try:
        age = time.time() - path.stat().st_mtime
        if age > ttl_sec:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _write_cache(provider: str, key: str, data: Any, cache_root: Path = CACHE_ROOT) -> None:
    try:
        cache_root.mkdir(parents=True, exist_ok=True)
        path = _cache_file(provider, key, cache_root)
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def _format_epoch(ts: int | float | None) -> str:
    if not ts:
        return "—"
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return "—"


def _format_bytes(size: int | None) -> str:
    if not size:
        return "—"
    val = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


# ---------------------------------------------------------------------------
# 1. CISA Known Exploited Vulnerabilities (KEV) — 100% Free, Zero API Key
# ---------------------------------------------------------------------------
def fetch_cisa_kev_catalog(cache_root: Path = CACHE_ROOT) -> tuple[dict[str, dict[str, Any]] | None, str]:
    """Download and cache CISA's official KEV catalog indexed by uppercase CVE ID."""
    cached = _read_cache("cisa_kev", "catalog_v1", ttl_sec=DEFAULT_CACHE_TTL_SEC, cache_root=cache_root)
    if isinstance(cached, dict):
        return cached, "OK (cached)"

    try:
        resp = requests.get(CISA_KEV_URL, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        payload = resp.json()
        vulns = payload.get("vulnerabilities") or []
        indexed: dict[str, dict[str, Any]] = {}
        for item in vulns:
            cve_id = str(item.get("cveID", "")).strip().upper()
            if cve_id:
                indexed[cve_id] = item
        _write_cache("cisa_kev", "catalog_v1", indexed, cache_root=cache_root)
        return indexed, "OK"
    except Exception as exc:
        return None, f"Failed to fetch CISA KEV catalog: {exc}"


def lookup_cisa_kev(cves: list[str], cache_root: Path = CACHE_ROOT) -> tuple[list[dict[str, Any]], str]:
    """Check a list of CVE IDs against CISA's Known Exploited Vulnerabilities catalog."""
    cleaned_cves = list(dict.fromkeys(c.strip().upper() for c in cves if c.strip()))
    if not cleaned_cves:
        return [], "No CVEs provided."

    catalog, status = fetch_cisa_kev_catalog(cache_root=cache_root)
    if catalog is None:
        return [], status

    results: list[dict[str, Any]] = []
    for cve_id in cleaned_cves:
        entry = catalog.get(cve_id)
        if entry:
            results.append(
                {
                    "cve_id": cve_id,
                    "in_kev": True,
                    "vendor": entry.get("vendorProject", "—"),
                    "product": entry.get("product", "—"),
                    "name": entry.get("vulnerabilityName", "—"),
                    "date_added": entry.get("dateAdded", "—"),
                    "due_date": entry.get("dueDate", "—"),
                    "ransomware_use": entry.get("knownRansomwareCampaignUse", "Unknown"),
                    "required_action": entry.get("requiredAction", ""),
                    "short_description": entry.get("shortDescription", ""),
                }
            )
        else:
            results.append(
                {
                    "cve_id": cve_id,
                    "in_kev": False,
                    "vendor": "—",
                    "product": "—",
                    "name": "Not listed in CISA KEV",
                    "date_added": "—",
                    "due_date": "—",
                    "ransomware_use": "—",
                    "required_action": "",
                    "short_description": "",
                }
            )
    return results, status


# ---------------------------------------------------------------------------
# 2. VirusTotal API v3 (Files, Behavior Summary, IPs, Domains, URLs)
# ---------------------------------------------------------------------------
def _vt_gui_url(indicator: str, ioc_type: str) -> str:
    if ioc_type in {"sha256", "sha1", "md5"}:
        return f"https://www.virustotal.com/gui/file/{indicator}"
    if ioc_type == "ipv4":
        return f"https://www.virustotal.com/gui/ip-address/{indicator}"
    if ioc_type == "domain":
        return f"https://www.virustotal.com/gui/domain/{indicator}"
    if ioc_type == "url":
        url_id = base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")
        return f"https://www.virustotal.com/gui/url/{url_id}"
    return "https://www.virustotal.com/gui/home/search"


def _normalize_vt_response(
    indicator: str,
    ioc_type: str,
    obj_data: dict[str, Any],
    behavior_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    attrs = obj_data.get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))
    total_engines = malicious + suspicious + harmless + undetected

    if malicious >= 5:
        verdict = "Malicious"
    elif malicious >= 1 or suspicious >= 2:
        verdict = "Suspicious"
    else:
        verdict = "Clean"

    # Sort vendor results: malicious -> suspicious -> others
    cat_rank = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3}
    raw_results = attrs.get("last_analysis_results") or {}
    vendor_rows = [
        {
            "Vendor": engine,
            "Category": str(info.get("category", "undetected")).title(),
            "Result": info.get("result") or "Clean / Undetected",
            "_rank": cat_rank.get(str(info.get("category", "")).lower(), 9),
        }
        for engine, info in raw_results.items()
        if isinstance(info, dict)
    ]
    vendor_rows.sort(key=lambda r: (r["_rank"], r["Vendor"].lower()))
    for r in vendor_rows:
        r.pop("_rank", None)

    sig_info = attrs.get("signature_info") or {}
    pe_info = {
        "OriginalFileName": sig_info.get("original name") or sig_info.get("internal name") or "—",
        "Product": sig_info.get("product") or "—",
        "Description": sig_info.get("description") or "—",
        "Signer": sig_info.get("signers") or ("Unsigned" if ioc_type in {"sha256", "sha1", "md5"} else "—"),
        "Verified": sig_info.get("verified") or "—",
        "Imphash": (attrs.get("pe_info") or {}).get("imphash") or "—",
    }

    threat_cls = attrs.get("popular_threat_classification") or {}
    threat_label = threat_cls.get("suggested_threat_label") or "—"

    summary_meta = {
        "Threat Label": threat_label,
        "Type": attrs.get("type_description") or ioc_type.upper(),
        "Size": _format_bytes(attrs.get("size")),
        "SHA-256": attrs.get("sha256") or (indicator if ioc_type == "sha256" else "—"),
        "SHA-1": attrs.get("sha1") or (indicator if ioc_type == "sha1" else "—"),
        "MD5": attrs.get("md5") or (indicator if ioc_type == "md5" else "—"),
        "Reputation": attrs.get("reputation", 0),
        "First Seen": _format_epoch(attrs.get("first_submission_date") or attrs.get("creation_date")),
        "Last Analysis": _format_epoch(attrs.get("last_analysis_date")),
        "AS Owner / Registrar": attrs.get("as_owner") or attrs.get("registrar") or "—",
        "Country": attrs.get("country") or "—",
    }

    behavior_summary: dict[str, Any] = {}
    if isinstance(behavior_data, dict):
        b = behavior_data.get("data") or behavior_data
        if isinstance(b, dict):
            behavior_summary = {
                "mitre_attack_techniques": [
                    f"{t.get('id', '')} ({t.get('signature_description', '')})".strip()
                    if isinstance(t, dict)
                    else str(t)
                    for t in (b.get("mitre_attack_techniques") or [])[:15]
                ],
                "processes_created": [str(p) for p in (b.get("processes_created") or [])[:15]],
                "command_executions": [str(c) for c in (b.get("command_executions") or [])[:15]],
                "files_written": [str(f) for f in (b.get("files_written") or [])[:15]],
                "registry_keys_set": [
                    f"{rk.get('key', '')} = {rk.get('value', '')}".strip(" =")
                    if isinstance(rk, dict)
                    else str(rk)
                    for rk in (b.get("registry_keys_set") or [])[:15]
                ],
                "dns_lookups": [
                    str(d.get("hostname", d)) if isinstance(d, dict) else str(d)
                    for d in (b.get("dns_lookups") or [])[:15]
                ],
                "ip_traffic": [
                    f"{ip.get('destination_ip', '')}:{ip.get('destination_port', '')}".strip(":")
                    if isinstance(ip, dict)
                    else str(ip)
                    for ip in (b.get("ip_traffic") or [])[:15]
                ],
            }

    return {
        "indicator": indicator,
        "ioc_type": ioc_type,
        "found": True,
        "vt_gui_url": _vt_gui_url(indicator, ioc_type),
        "verdict": verdict,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "total_engines": total_engines,
        "threat_label": threat_label,
        "summary_meta": summary_meta,
        "pe_info": pe_info,
        "names": (attrs.get("names") or [])[:10],
        "tags": (attrs.get("tags") or [])[:15],
        "vendor_results": vendor_rows,
        "behavior": behavior_summary,
        "cached": False,
        "error": None,
    }


def lookup_virustotal(
    indicator: str,
    ioc_type: str | None = None,
    include_behavior: bool = True,
    cache_root: Path = CACHE_ROOT,
) -> dict[str, Any]:
    """Query VirusTotal API v3 for a file hash, IPv4, domain, or URL with 24h local caching."""
    cleaned = refang_text(indicator).strip()
    kind = ioc_type or classify_indicator(cleaned)
    api_key = get_vt_api_key()
    if not api_key:
        return {
            "indicator": cleaned,
            "ioc_type": kind,
            "found": False,
            "vt_gui_url": _vt_gui_url(cleaned, kind),
            "error": "VirusTotal API key (`VT_API_KEY`) is not configured in `.env`.",
        }

    cache_key = f"{kind}:{cleaned}:beh={int(include_behavior)}"
    cached = _read_cache("vt", cache_key, ttl_sec=DEFAULT_CACHE_TTL_SEC, cache_root=cache_root)
    if isinstance(cached, dict):
        cached["cached"] = True
        return cached

    if kind in {"sha256", "sha1", "md5"}:
        endpoint = f"{VT_API_BASE}/files/{cleaned}"
    elif kind == "ipv4":
        endpoint = f"{VT_API_BASE}/ip_addresses/{cleaned}"
    elif kind == "domain":
        endpoint = f"{VT_API_BASE}/domains/{cleaned}"
    elif kind == "url":
        url_id = base64.urlsafe_b64encode(cleaned.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"{VT_API_BASE}/urls/{url_id}"
    else:
        return {
            "indicator": cleaned,
            "ioc_type": kind,
            "found": False,
            "vt_gui_url": _vt_gui_url(cleaned, kind),
            "error": f"Unsupported indicator type for VirusTotal: `{kind}`.",
        }

    headers = {"x-apikey": api_key, "Accept": "application/json"}
    try:
        resp = requests.get(endpoint, headers=headers, timeout=DEFAULT_TIMEOUT)
        if resp.status_code == 404:
            not_found = {
                "indicator": cleaned,
                "ioc_type": kind,
                "found": False,
                "vt_gui_url": _vt_gui_url(cleaned, kind),
                "cached": False,
                "error": "Not found in VirusTotal database.",
            }
            return not_found
        if resp.status_code == 401:
            return {"indicator": cleaned, "ioc_type": kind, "found": False, "error": "VirusTotal rejected `VT_API_KEY` (HTTP 401)."}
        if resp.status_code == 429:
            return {
                "indicator": cleaned,
                "ioc_type": kind,
                "found": False,
                "error": "VirusTotal rate limit hit (HTTP 429 — free tier is 4 requests/min, 500/day). Wait ~15s and retry.",
            }
        resp.raise_for_status()
        obj_data = resp.json().get("data") or {}

        behavior_data = None
        if include_behavior and kind in {"sha256", "sha1", "md5"}:
            try:
                b_resp = requests.get(f"{VT_API_BASE}/files/{cleaned}/behaviour_summary", headers=headers, timeout=DEFAULT_TIMEOUT)
                if b_resp.status_code == 200:
                    behavior_data = b_resp.json()
            except Exception:
                behavior_data = None

        normalized = _normalize_vt_response(cleaned, kind, obj_data, behavior_data)
        _write_cache("vt", cache_key, normalized, cache_root=cache_root)
        return normalized
    except Exception as exc:
        return {
            "indicator": cleaned,
            "ioc_type": kind,
            "found": False,
            "vt_gui_url": _vt_gui_url(cleaned, kind),
            "error": f"VirusTotal request failed: {exc}",
        }


# ---------------------------------------------------------------------------
# 3. Abuse.ch Suite (MalwareBazaar, ThreatFox, URLhaus)
# ---------------------------------------------------------------------------
def lookup_abusech(
    indicator: str,
    ioc_type: str | None = None,
    cache_root: Path = CACHE_ROOT,
) -> dict[str, Any]:
    """Query MalwareBazaar (hashes), ThreatFox (IPs/domains), or URLhaus (URLs) via Abuse.ch."""
    cleaned = refang_text(indicator).strip()
    kind = ioc_type or classify_indicator(cleaned)
    api_key = get_abusech_api_key()
    if not api_key:
        return {
            "indicator": cleaned,
            "ioc_type": kind,
            "source": "Abuse.ch",
            "found": False,
            "error": "Abuse.ch Auth-Key (`ABUSECH_API_KEY`) is not configured in `.env`.",
        }

    cache_key = f"{kind}:{cleaned}"
    cached = _read_cache("abusech", cache_key, ttl_sec=DEFAULT_CACHE_TTL_SEC, cache_root=cache_root)
    if isinstance(cached, dict):
        cached["cached"] = True
        return cached

    headers = {"Auth-Key": api_key}
    try:
        if kind in {"sha256", "sha1", "md5"}:
            resp = requests.post(
                MALWAREBAZAAR_URL,
                headers=headers,
                data={"query": "get_info", "hash": cleaned},
                timeout=DEFAULT_TIMEOUT,
            )
            resp.raise_for_status()
            payload = resp.json()
            if payload.get("query_status") != "ok" or not payload.get("data"):
                result = {
                    "indicator": cleaned,
                    "ioc_type": kind,
                    "source": "MalwareBazaar",
                    "found": False,
                    "cached": False,
                    "error": None,
                }
            else:
                item = payload["data"][0]
                result = {
                    "indicator": cleaned,
                    "ioc_type": kind,
                    "source": "MalwareBazaar",
                    "found": True,
                    "signature": item.get("signature") or "Unclassified",
                    "file_name": item.get("file_name") or "—",
                    "file_type": item.get("file_type_mime") or item.get("file_type") or "—",
                    "delivery_method": item.get("delivery_method") or "—",
                    "first_seen": item.get("first_seen") or "—",
                    "imphash": item.get("imphash") or "—",
                    "tags": item.get("tags") or [],
                    "yara_rules": [y.get("rule_name", "") for y in (item.get("yara_rules") or []) if isinstance(y, dict)],
                    "cached": False,
                    "error": None,
                }
        elif kind in {"ipv4", "domain"}:
            resp = requests.post(
                THREATFOX_URL,
                headers=headers,
                json={"query": "search_ioc", "search_term": cleaned},
                timeout=DEFAULT_TIMEOUT,
            )
            resp.raise_for_status()
            payload = resp.json()
            if payload.get("query_status") != "ok" or not payload.get("data"):
                result = {
                    "indicator": cleaned,
                    "ioc_type": kind,
                    "source": "ThreatFox",
                    "found": False,
                    "cached": False,
                    "error": None,
                }
            else:
                item = payload["data"][0]
                result = {
                    "indicator": cleaned,
                    "ioc_type": kind,
                    "source": "ThreatFox",
                    "found": True,
                    "signature": item.get("malware_printable") or item.get("malware") or "Unknown",
                    "threat_type": item.get("threat_type_desc") or item.get("threat_type") or "—",
                    "confidence": item.get("confidence_level", 0),
                    "first_seen": item.get("first_seen") or "—",
                    "last_seen": item.get("last_seen") or "—",
                    "tags": item.get("tags") or [],
                    "cached": False,
                    "error": None,
                }
        elif kind == "url":
            resp = requests.post(
                URLHAUS_URL,
                headers=headers,
                data={"url": cleaned},
                timeout=DEFAULT_TIMEOUT,
            )
            resp.raise_for_status()
            payload = resp.json()
            if payload.get("query_status") != "ok":
                result = {
                    "indicator": cleaned,
                    "ioc_type": kind,
                    "source": "URLhaus",
                    "found": False,
                    "cached": False,
                    "error": None,
                }
            else:
                result = {
                    "indicator": cleaned,
                    "ioc_type": kind,
                    "source": "URLhaus",
                    "found": True,
                    "signature": payload.get("threat") or "malware_download",
                    "url_status": payload.get("url_status") or "—",
                    "first_seen": payload.get("date_added") or "—",
                    "tags": payload.get("tags") or [],
                    "cached": False,
                    "error": None,
                }
        else:
            return {
                "indicator": cleaned,
                "ioc_type": kind,
                "source": "Abuse.ch",
                "found": False,
                "error": f"Unsupported indicator type for Abuse.ch: `{kind}`.",
            }

        _write_cache("abusech", cache_key, result, cache_root=cache_root)
        return result
    except Exception as exc:
        return {
            "indicator": cleaned,
            "ioc_type": kind,
            "source": "Abuse.ch",
            "found": False,
            "error": f"Abuse.ch request failed: {exc}",
        }


def format_enrichment_for_prompt(
    vt_data: dict[str, Any] | None = None,
    abuse_data: dict[str, Any] | None = None,
    kev_entries: list[dict[str, Any]] | None = None,
) -> str:
    """Format enriched VirusTotal, Abuse.ch, and CISA KEV context cleanly to append to a CTI report."""
    lines: list[str] = ["--- Threat Intel Enrichment Context ---"]

    if kev_entries:
        kev_hits = [e for e in kev_entries if e.get("in_kev")]
        if kev_hits:
            lines.append("CISA KEV Confirmed Exploited CVEs:")
            for item in kev_hits:
                lines.append(
                    f"- {item['cve_id']} ({item['vendor']} {item['product']}): {item['name']} "
                    f"[Ransomware: {item['ransomware_use']}]"
                )

    if vt_data and vt_data.get("found"):
        lines.append(
            f"VirusTotal ({vt_data['ioc_type']} {vt_data['indicator']}): "
            f"{vt_data['malicious']}/{vt_data['total_engines']} malicious "
            f"(Threat Label: {vt_data.get('threat_label', '—')})"
        )
        pe = vt_data.get("pe_info") or {}
        if pe.get("OriginalFileName") and pe["OriginalFileName"] != "—":
            lines.append(f"- PE OriginalFileName: {pe['OriginalFileName']} | Signer: {pe.get('Signer', '—')}")
        beh = vt_data.get("behavior") or {}
        if beh.get("command_executions"):
            lines.append("- VT Sandbox Commands: " + "; ".join(beh["command_executions"][:6]))
        if beh.get("processes_created"):
            lines.append("- VT Processes Created: " + "; ".join(beh["processes_created"][:6]))
        if beh.get("registry_keys_set"):
            lines.append("- VT Registry Keys Set: " + "; ".join(beh["registry_keys_set"][:5]))
        if beh.get("dns_lookups"):
            lines.append("- VT DNS Lookups: " + ", ".join(beh["dns_lookups"][:6]))
        if beh.get("mitre_attack_techniques"):
            lines.append("- VT ATT&CK Techniques: " + "; ".join(beh["mitre_attack_techniques"][:6]))

    if abuse_data and abuse_data.get("found"):
        tags_str = ", ".join(abuse_data.get("tags") or [])
        lines.append(
            f"Abuse.ch {abuse_data.get('source', '')}: Family/Threat={abuse_data.get('signature', '—')}"
            + (f" | Tags: {tags_str}" if tags_str else "")
        )

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 4. Quota-Safe Batch Enrichment (KEV + Abuse.ch + Capped VirusTotal)
# ---------------------------------------------------------------------------
def _is_vt_cached(indicator: str, ioc_type: str, include_behavior: bool, cache_root: Path = CACHE_ROOT) -> bool:
    cache_key = f"{ioc_type}:{indicator}:beh={int(include_behavior)}"
    return _read_cache("vt", cache_key, ttl_sec=DEFAULT_CACHE_TTL_SEC, cache_root=cache_root) is not None


def batch_enrich_report(
    text: str,
    max_vt_live: int = 3,
    max_abusech: int = 10,
    cache_root: Path = CACHE_ROOT,
) -> dict[str, Any]:
    """Enrich extracted CVEs (CISA KEV) and top IOCs (Abuse.ch + rate-limit-safe VirusTotal)."""
    iocs = extract_iocs(text)

    kev_entries: list[dict[str, Any]] = []
    kev_status = "No CVEs found"
    if iocs["cves"]:
        kev_entries, kev_status = lookup_cisa_kev(iocs["cves"], cache_root=cache_root)

    # Prioritize hashes -> public IPv4 -> domains -> URLs
    ordered_iocs: list[tuple[str, str]] = (
        [(h, "sha256") for h in iocs["sha256"]]
        + [(h, "sha1") for h in iocs["sha1"]]
        + [(h, "md5") for h in iocs["md5"]]
        + [(ip, "ipv4") for ip in iocs["ipv4"]]
        + [(d, "domain") for d in iocs["domains"]]
        + [(u, "url") for u in iocs["urls"]]
    )

    vt_enabled = bool(get_vt_api_key())
    abuse_enabled = bool(get_abusech_api_key())
    vt_live_used = 0
    vt_cached_used = 0
    vt_rate_limited = False
    enriched_rows: list[dict[str, Any]] = []

    for indicator, kind in ordered_iocs[:max_abusech]:
        abuse_res = (
            lookup_abusech(indicator, ioc_type=kind, cache_root=cache_root)
            if abuse_enabled
            else {"found": False, "source": "Abuse.ch", "error": None}
        )

        vt_res: dict[str, Any] | None = None
        if vt_enabled and not vt_rate_limited:
            # Prefer cached full-behavior hit first, then cached summary hit, else use live budget
            if _is_vt_cached(indicator, kind, True, cache_root=cache_root):
                vt_res = lookup_virustotal(indicator, ioc_type=kind, include_behavior=True, cache_root=cache_root)
                vt_cached_used += 1
            elif _is_vt_cached(indicator, kind, False, cache_root=cache_root):
                vt_res = lookup_virustotal(indicator, ioc_type=kind, include_behavior=False, cache_root=cache_root)
                vt_cached_used += 1
            elif vt_live_used < max_vt_live:
                # Use include_behavior=False in batch mode (1 VT request/IOC to stay under 4 req/min)
                vt_res = lookup_virustotal(indicator, ioc_type=kind, include_behavior=False, cache_root=cache_root)
                vt_live_used += 1
                if vt_res.get("error") and "429" in str(vt_res["error"]):
                    vt_rate_limited = True

        vt_summary = "Skipped (VT cap)"
        vt_verdict = "—"
        pe_orig = "—"
        vt_gui = _vt_gui_url(indicator, kind)
        if not vt_enabled:
            vt_summary = "No VT key"
        elif vt_res is not None:
            if vt_res.get("found"):
                vt_summary = f"{vt_res['malicious']}/{vt_res['total_engines']}"
                vt_verdict = vt_res.get("verdict", "—")
                pe_orig = (vt_res.get("pe_info") or {}).get("OriginalFileName", "—")
            elif vt_res.get("error"):
                vt_summary = "Not found" if "Not found" in vt_res["error"] else "Rate limited / Error"

        abuse_summary = "—"
        if abuse_res.get("found"):
            abuse_summary = f"{abuse_res.get('source', 'Abuse.ch')}: {abuse_res.get('signature', 'Matched')}"
        elif not abuse_enabled:
            abuse_summary = "No key"

        enriched_rows.append(
            {
                "indicator": indicator,
                "ioc_type": kind,
                "vt_score": vt_summary,
                "vt_verdict": vt_verdict,
                "abusech": abuse_summary,
                "original_filename": pe_orig,
                "vt_gui_url": vt_gui,
                "vt_data": vt_res if (vt_res and vt_res.get("found")) else None,
                "abuse_data": abuse_res if abuse_res.get("found") else None,
            }
        )

    return {
        "cves": kev_entries,
        "kev_status": kev_status,
        "iocs": enriched_rows,
        "total_extracted": len(ordered_iocs),
        "vt_live_used": vt_live_used,
        "vt_cached_used": vt_cached_used,
        "vt_rate_limited": vt_rate_limited,
    }


def format_batch_enrichment_for_prompt(batch: dict[str, Any]) -> str:
    """Format batch KEV + Abuse.ch + VirusTotal findings cleanly for appending to Step 2 text."""
    lines: list[str] = ["--- Threat Intel Enrichment Summary ---"]
    kev_hits = [c for c in (batch.get("cves") or []) if c.get("in_kev")]
    if kev_hits:
        lines.append("CISA KEV Confirmed Exploited CVEs:")
        for item in kev_hits:
            lines.append(
                f"- {item['cve_id']} ({item['vendor']} {item['product']}): {item['name']} "
                f"[Ransomware: {item['ransomware_use']}]"
            )

    ioc_lines: list[str] = []
    for row in batch.get("iocs") or []:
        parts = []
        if row.get("vt_verdict") not in {None, "—"}:
            parts.append(f"VT={row['vt_score']} ({row['vt_verdict']})")
        if row.get("abusech") not in {None, "—", "No key"}:
            parts.append(row["abusech"])
        if row.get("original_filename") not in {None, "—"}:
            parts.append(f"OriginalFileName={row['original_filename']}")
        if parts:
            ioc_lines.append(f"- [{row['ioc_type'].upper()}] {row['indicator']}: " + " | ".join(parts))

    if ioc_lines:
        lines.append("Enriched IOCs:")
        lines.extend(ioc_lines)

    return "\n".join(lines) if len(lines) > 1 else ""


# ---------------------------------------------------------------------------
# 5. SigmaHQ Community Overlap Search (No API Key Required — 24h Cached Tree)
# ---------------------------------------------------------------------------
def fetch_sigmahq_rule_index(cache_root: Path = CACHE_ROOT) -> tuple[list[str] | None, str]:
    """Fetch and cache the list of SigmaHQ/sigma `.yml` rule paths (no API key required)."""
    cached = _read_cache("sigmahq", "rules_tree_v1", ttl_sec=DEFAULT_CACHE_TTL_SEC, cache_root=cache_root)
    if isinstance(cached, list):
        return cached, "OK (cached)"

    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Strata-Detection-Workbench"}
    gh_token = os.getenv("GITHUB_TOKEN", "").strip()
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    try:
        resp = requests.get(SIGMAHQ_TREE_URL, headers=headers, timeout=20)
        if resp.status_code == 403:
            return None, "GitHub public API rate limit reached (60 req/hr). Set optional `GITHUB_TOKEN` in `.env` or retry later."
        resp.raise_for_status()
        tree = resp.json().get("tree") or []
        rule_paths = [
            item["path"]
            for item in tree
            if isinstance(item, dict)
            and item.get("type") == "blob"
            and str(item.get("path", "")).startswith("rules/")
            and str(item.get("path", "")).endswith(".yml")
        ]
        _write_cache("sigmahq", "rules_tree_v1", rule_paths, cache_root=cache_root)
        return rule_paths, "OK"
    except Exception as exc:
        return None, f"Failed to fetch SigmaHQ rule index: {exc}"


def _extract_rule_search_tokens(rule_slug: str, mitre_technique: str, yaml_text: str) -> tuple[set[str], set[str]]:
    """Extract high-priority binary/tool tokens and general tokens from a Sigma rule."""
    binary_tokens: set[str] = set()
    general_tokens: set[str] = set()

    # Extract executable/DLL stems (highest signal!) from YAML
    for match in re.findall(r"([a-zA-Z0-9_-]{3,32})\.(?:exe|dll|ps1|bat|msi|vbs|sys)\b", yaml_text, flags=re.IGNORECASE):
        tok = match.lower()
        if tok not in _SIGMAHQ_STOPWORDS:
            binary_tokens.add(tok)

    # Extract slug and technique name tokens
    for raw in (rule_slug, mitre_technique):
        for tok in re.findall(r"[a-zA-Z0-9]{3,}", raw.lower()):
            if tok in _SIGMAHQ_STOPWORDS or re.fullmatch(r"t\d{4}", tok) or tok.isdigit():
                continue
            general_tokens.add(tok)

    # Also grab YAML logsource category token if present
    cat_match = re.search(r"category:\s*([a-zA-Z0-9_-]+)", yaml_text)
    if cat_match:
        general_tokens.add(cat_match.group(1).lower())

    return binary_tokens, general_tokens


def search_sigmahq_overlap(
    rule_slug: str,
    mitre_technique: str,
    yaml_text: str,
    limit: int = 8,
    cache_root: Path = CACHE_ROOT,
) -> tuple[list[dict[str, Any]], str]:
    """Find potentially overlapping official SigmaHQ community rules using the cached repo index."""
    paths, status = fetch_sigmahq_rule_index(cache_root=cache_root)
    if paths is None:
        return [], status

    binary_tokens, general_tokens = _extract_rule_search_tokens(rule_slug, mitre_technique, yaml_text)
    if not binary_tokens and not general_tokens:
        return [], "No searchable tokens found in rule."

    scored: list[tuple[int, str, list[str]]] = []
    for path in paths:
        lower_path = path.lower()
        stem = Path(lower_path).stem
        path_tokens = set(re.findall(r"[a-z0-9]+", stem))

        score = 0
        matched: list[str] = []
        for btok in binary_tokens:
            if btok in path_tokens or btok in stem:
                score += 5
                matched.append(btok)
        for gtok in general_tokens:
            if gtok in path_tokens:
                score += 2
                if gtok not in matched:
                    matched.append(gtok)

        if score >= 5 or (score >= 4 and len(matched) >= 2):
            scored.append((score, path, matched))

    scored.sort(key=lambda item: (-item[0], len(item[1]), item[1]))
    results: list[dict[str, Any]] = []
    for score, path, matched in scored[:limit]:
        parts = path.split("/")
        category = parts[2] if len(parts) > 3 else (parts[1] if len(parts) > 2 else "general")
        results.append(
            {
                "rule_file": Path(path).name,
                "category": category,
                "matched_terms": ", ".join(matched[:5]),
                "score": score,
                "path": path,
                "github_url": f"{SIGMAHQ_GITHUB_BLOB_BASE}{path}",
                "raw_url": f"{SIGMAHQ_RAW_BASE}{path}",
            }
        )
    return results, status


def fetch_sigmahq_rule_yaml(raw_url: str, cache_root: Path = CACHE_ROOT) -> tuple[str | None, str]:
    """Fetch and cache the raw YAML of an official SigmaHQ rule (no API key required)."""
    cached = _read_cache("sigmahq_yaml", raw_url, ttl_sec=DEFAULT_CACHE_TTL_SEC, cache_root=cache_root)
    if isinstance(cached, dict) and "yaml" in cached:
        return cached["yaml"], "OK (cached)"

    try:
        resp = requests.get(raw_url, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        text = resp.text
        _write_cache("sigmahq_yaml", raw_url, {"yaml": text}, cache_root=cache_root)
        return text, "OK"
    except Exception as exc:
        return None, f"Failed to fetch SigmaHQ rule YAML: {exc}"


def _quote_vals(values: list[str], quote: str = '"') -> str:
    escaped = [v.replace("\\", "\\\\").replace(quote, f"\\{quote}") for v in values]
    return ", ".join(f"{quote}{v}{quote}" for v in escaped)


def _lucene_or_group(values: list[str]) -> str:
    escaped = [v.replace("\\", "\\\\").replace('"', '\\"') for v in values]
    return " OR ".join(f'"{v}"' for v in escaped)


def extract_iocs_from_enriched_list(enriched_iocs: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Group persisted pack `enriched_iocs` rows into the standard IOC bucket dictionary."""
    buckets: dict[str, list[str]] = {"sha256": [], "sha1": [], "md5": [], "ipv4": [], "domains": [], "urls": []}
    for row in enriched_iocs or []:
        ind = str(row.get("indicator") or "").strip()
        kind = str(row.get("ioc_type") or classify_indicator(ind)).lower()
        if not ind:
            continue
        if kind == "sha256" and ind not in buckets["sha256"]:
            buckets["sha256"].append(ind)
        elif kind == "sha1" and ind not in buckets["sha1"]:
            buckets["sha1"].append(ind)
        elif kind == "md5" and ind not in buckets["md5"]:
            buckets["md5"].append(ind)
        elif kind == "ipv4" and ind not in buckets["ipv4"]:
            buckets["ipv4"].append(ind)
        elif kind == "domain" and ind not in buckets["domains"]:
            buckets["domains"].append(ind)
        elif kind == "url" and ind not in buckets["urls"]:
            buckets["urls"].append(ind)
    return buckets


def generate_ioc_hunt_queries(
    iocs: dict[str, list[str]],
    siem_format: str = "lucene",
    max_per_type: int = 50,
) -> dict[str, str]:
    """Deterministically generate ready-to-run SIEM IOC hunting queries (zero AI cost).

    Supports `lucene` (Elastic ECS), `esql` (Elastic ES|QL), `splunk` (Splunk SPL), and `kql` (Sentinel / MDE KQL).
    Returns a dict mapping category labels (`File Hashes`, `IPv4 Addresses`, `Domains / DNS`, `URLs`, `Combined Hunt`)
    to query strings (only non-empty categories are included).
    """
    fmt = (siem_format or "lucene").strip().lower()
    if fmt not in IOC_HUNT_FORMATS:
        fmt = "lucene"

    sha256 = list(dict.fromkeys(iocs.get("sha256") or []))[:max_per_type]
    sha1 = list(dict.fromkeys(iocs.get("sha1") or []))[:max_per_type]
    md5 = list(dict.fromkeys(iocs.get("md5") or []))[:max_per_type]
    ipv4 = list(dict.fromkeys(iocs.get("ipv4") or []))[:max_per_type]
    domains = list(dict.fromkeys(iocs.get("domains") or []))[:max_per_type]
    urls = list(dict.fromkeys(iocs.get("urls") or []))[:max_per_type]

    queries: dict[str, str] = {}
    combined_clauses: list[str] = []

    if fmt == "lucene":
        hash_parts: list[str] = []
        if sha256:
            g = _lucene_or_group(sha256)
            hash_parts.append(f"(file.hash.sha256:({g}) OR process.hash.sha256:({g}))")
        if sha1:
            g = _lucene_or_group(sha1)
            hash_parts.append(f"(file.hash.sha1:({g}) OR process.hash.sha1:({g}))")
        if md5:
            g = _lucene_or_group(md5)
            hash_parts.append(f"(file.hash.md5:({g}) OR process.hash.md5:({g}))")
        if hash_parts:
            q = " OR ".join(hash_parts)
            queries["File Hashes"] = q
            combined_clauses.append(f"({q})")
        if ipv4:
            g = _lucene_or_group(ipv4)
            q = f"destination.ip:({g}) OR source.ip:({g})"
            queries["IPv4 Addresses"] = q
            combined_clauses.append(f"({q})")
        if domains:
            g = _lucene_or_group(domains)
            q = f"dns.question.name:({g}) OR destination.domain:({g}) OR url.domain:({g})"
            queries["Domains / DNS"] = q
            combined_clauses.append(f"({q})")
        if urls:
            g = _lucene_or_group(urls)
            q = f"url.original:({g}) OR url.full:({g})"
            queries["URLs"] = q
            combined_clauses.append(f"({q})")
        if combined_clauses:
            queries["Combined Hunt"] = " OR\n".join(combined_clauses)

    elif fmt == "esql":
        hash_parts = []
        if sha256:
            v = _quote_vals(sha256)
            hash_parts.append(f"(file.hash.sha256 IN ({v}) OR process.hash.sha256 IN ({v}))")
        if sha1:
            v = _quote_vals(sha1)
            hash_parts.append(f"(file.hash.sha1 IN ({v}) OR process.hash.sha1 IN ({v}))")
        if md5:
            v = _quote_vals(md5)
            hash_parts.append(f"(file.hash.md5 IN ({v}) OR process.hash.md5 IN ({v}))")
        if hash_parts:
            clause = " OR ".join(hash_parts)
            queries["File Hashes"] = f"FROM logs-*\n| WHERE {clause}\n| LIMIT 200"
            combined_clauses.append(f"({clause})")
        if ipv4:
            v = _quote_vals(ipv4)
            clause = f"destination.ip IN ({v}) OR source.ip IN ({v})"
            queries["IPv4 Addresses"] = f"FROM logs-*\n| WHERE {clause}\n| LIMIT 200"
            combined_clauses.append(f"({clause})")
        if domains:
            v = _quote_vals(domains)
            clause = f"dns.question.name IN ({v}) OR destination.domain IN ({v}) OR url.domain IN ({v})"
            queries["Domains / DNS"] = f"FROM logs-*\n| WHERE {clause}\n| LIMIT 200"
            combined_clauses.append(f"({clause})")
        if urls:
            v = _quote_vals(urls)
            clause = f"url.original IN ({v}) OR url.full IN ({v})"
            queries["URLs"] = f"FROM logs-*\n| WHERE {clause}\n| LIMIT 200"
            combined_clauses.append(f"({clause})")
        if combined_clauses:
            queries["Combined Hunt"] = "FROM logs-*\n| WHERE " + "\n   OR ".join(combined_clauses) + "\n| LIMIT 200"

    elif fmt == "splunk":
        hash_parts = []
        if sha256:
            v = _quote_vals(sha256)
            hash_parts.append(f"(sha256 IN ({v}) OR SHA256 IN ({v}))")
        if sha1:
            v = _quote_vals(sha1)
            hash_parts.append(f"(sha1 IN ({v}) OR SHA1 IN ({v}))")
        if md5:
            v = _quote_vals(md5)
            hash_parts.append(f"(md5 IN ({v}) OR MD5 IN ({v}))")
        if hash_parts:
            clause = " OR ".join(hash_parts)
            queries["File Hashes"] = f"index=* ({clause})"
            combined_clauses.append(f"({clause})")
        if ipv4:
            v = _quote_vals(ipv4)
            clause = f"dest_ip IN ({v}) OR DestinationIp IN ({v}) OR src_ip IN ({v})"
            queries["IPv4 Addresses"] = f"index=* ({clause})"
            combined_clauses.append(f"({clause})")
        if domains:
            v = _quote_vals(domains)
            clause = f"query IN ({v}) OR QueryName IN ({v}) OR dest_host IN ({v})"
            queries["Domains / DNS"] = f"index=* ({clause})"
            combined_clauses.append(f"({clause})")
        if urls:
            v = _quote_vals(urls)
            clause = f"url IN ({v}) OR uri IN ({v})"
            queries["URLs"] = f"index=* ({clause})"
            combined_clauses.append(f"({clause})")
        if combined_clauses:
            queries["Combined Hunt"] = "index=* (\n  " + "\n  OR ".join(combined_clauses) + "\n)"

    elif fmt == "kql":
        hash_parts = []
        if sha256:
            hash_parts.append(f"SHA256 in~ ({_quote_vals(sha256)})")
        if sha1:
            hash_parts.append(f"SHA1 in~ ({_quote_vals(sha1)})")
        if md5:
            hash_parts.append(f"MD5 in~ ({_quote_vals(md5)})")
        if hash_parts:
            clause = " or ".join(hash_parts)
            queries["File Hashes"] = (
                f"union DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents\n| where {clause}"
            )
            combined_clauses.append(f"// File Hashes\n{queries['File Hashes']}")
        if ipv4:
            v = _quote_vals(ipv4)
            queries["IPv4 Addresses"] = f"DeviceNetworkEvents\n| where RemoteIP in ({v}) or LocalIP in ({v})"
            combined_clauses.append(f"// IPv4 Addresses\n{queries['IPv4 Addresses']}")
        if domains:
            v = _quote_vals(domains)
            queries["Domains / DNS"] = (
                f"union DeviceNetworkEvents, DnsEvents\n| where RemoteUrl has_any ({v}) or Name in~ ({v})"
            )
            combined_clauses.append(f"// Domains / DNS\n{queries['Domains / DNS']}")
        if urls:
            v = _quote_vals(urls)
            queries["URLs"] = f"DeviceNetworkEvents\n| where RemoteUrl in~ ({v})"
            combined_clauses.append(f"// URLs\n{queries['URLs']}")
        if combined_clauses:
            queries["Combined Hunt"] = "\n\n".join(combined_clauses)

    return queries


def fetch_atomic_red_team_tests(
    mitre_technique: str,
    yaml_text: str = "",
    limit: int = 8,
    cache_root: Path = CACHE_ROOT,
) -> tuple[list[dict[str, Any]], str]:
    """Fetch official Atomic Red Team test metadata for a rule's ATT&CK technique (zero API key, 24h cache).

    Strictly read-only metadata (test names, platforms, executor type, elevation requirement, description,
    and GitHub documentation links) — never executes commands.
    """
    tech_id = ""
    m = re.search(r"T\d{4}(?:\.\d{3})?", mitre_technique or "", flags=re.IGNORECASE)
    if m:
        tech_id = m.group(0).upper()
    elif yaml_text:
        m2 = re.search(r"attack\.(t\d{4}(?:\.\d{3})?)", yaml_text, flags=re.IGNORECASE)
        if m2:
            tech_id = m2.group(1).upper()

    if not tech_id:
        return [], "No MITRE ATT&CK technique ID (e.g. T1003.001) found on this rule."

    candidates = [tech_id]
    if tech_id in _ATOMIC_LEGACY_FALLBACK:
        candidates.append(_ATOMIC_LEGACY_FALLBACK[tech_id])
    if "." in tech_id:
        parent_id = tech_id.split(".")[0]
        if parent_id not in candidates:
            candidates.append(parent_id)

    cached = _read_cache("atomic_tests", tech_id, ttl_sec=DEFAULT_CACHE_TTL_SEC, cache_root=cache_root)
    if isinstance(cached, dict) and isinstance(cached.get("tests"), list):
        return cached["tests"][:limit], f"OK (cached · {cached.get('resolved_id', tech_id)})"

    last_err = ""
    for cand_id in candidates:
        raw_url = f"{ATOMIC_RAW_BASE}{cand_id}/{cand_id}.yaml"
        doc_url = f"{ATOMIC_GITHUB_BASE}{cand_id}/{cand_id}.md"
        try:
            resp = requests.get(raw_url, timeout=DEFAULT_TIMEOUT)
            if resp.status_code == 404:
                continue
            resp.raise_for_status()
            parsed = yaml.safe_load(resp.text)
            if not isinstance(parsed, dict):
                continue

            raw_tests = parsed.get("atomic_tests") or []
            display_name = str(parsed.get("display_name") or cand_id)
            tests_out: list[dict[str, Any]] = []
            for idx, item in enumerate(raw_tests, start=1):
                if not isinstance(item, dict):
                    continue
                executor = item.get("executor") or {}
                exec_name = str(executor.get("name") or "manual") if isinstance(executor, dict) else "manual"
                elevated = bool(executor.get("elevation_required")) if isinstance(executor, dict) else False
                platforms = [str(p) for p in (item.get("supported_platforms") or []) if p]
                desc = re.sub(r"\s+", " ", str(item.get("description") or "").strip())
                if len(desc) > 260:
                    desc = desc[:257].rstrip() + "..."
                tests_out.append(
                    {
                        "test_number": idx,
                        "technique_id": cand_id,
                        "technique_name": display_name,
                        "name": str(item.get("name") or f"Atomic Test #{idx}"),
                        "guid": str(item.get("auto_generated_guid") or ""),
                        "platforms": platforms or ["unknown"],
                        "executor": exec_name,
                        "elevation_required": elevated,
                        "description": desc,
                        "github_url": doc_url,
                        "yaml_url": f"{ATOMIC_GITHUB_BASE}{cand_id}/{cand_id}.yaml",
                    }
                )

            _write_cache(
                "atomic_tests",
                tech_id,
                {"resolved_id": cand_id, "tests": tests_out},
                cache_root=cache_root,
            )
            return tests_out[:limit], f"OK ({cand_id})"
        except Exception as exc:
            last_err = str(exc)

    if last_err:
        return [], f"Failed to fetch Atomic Red Team catalog: {last_err}"
    return [], f"No official Atomic Red Team YAML found for `{tech_id}`."
