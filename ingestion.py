"""CTI report ingestion helpers for URLs, PDFs, text files, and demo content."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

import pymupdf
import trafilatura

SAMPLE_REPORT = """Intrusion Summary: Phishing ISO to Ransomware Staging
1. Initial Access & Execution: A user mounted a malicious ISO archive and executed an embedded LNK shortcut. The shortcut invoked cmd.exe to launch rundll32.exe, loading a malicious DLL from C:\\Users\\Public\\Libraries\\update.dll via the DllRegisterServer export.
2. Discovery: Shortly after execution, the threat actor performed Active Directory domain controller enumeration using nltest.exe /dclist: and queried domain administrator groups via net.exe group "Domain Admins" /domain.
3. Persistence: The operator created a scheduled task named WindowsUpdateCheck via schtasks.exe /create /tn WindowsUpdateCheck /tr C:\\ProgramData\\updater.exe /sc onlogon /ru SYSTEM.
4. Exfiltration: Prior to impact, the actor staged archives and transferred sensitive files to MEGA cloud storage using rclone.exe with the copy command and --transfers flag."""

_BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "metadata.google.internal"}


def validate_url(url: str) -> tuple[bool, str]:
    """Validate that a URL uses http/https and does not target local or private IP literals."""
    cleaned = url.strip()
    if not cleaned:
        return False, "Please enter a threat report URL."

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "Only `http://` and `https://` URLs are supported."

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "URL is missing a valid hostname."

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
        return False, f"Blocked local or internal hostname: `{hostname}`."

    try:
        ip_obj = ipaddress.ip_address(hostname)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            return False, f"Blocked non-public IP address: `{hostname}`."
    except ValueError:
        # Hostname is a domain name, not an IP literal.
        pass

    return True, "OK"


def extract_from_url(url: str) -> tuple[str | None, str]:
    """Download a webpage locally and extract its main readable article body."""
    is_safe, validation_msg = validate_url(url)
    if not is_safe:
        return None, validation_msg

    try:
        downloaded = trafilatura.fetch_url(url.strip())
    except Exception as exc:
        return None, f"Network error while fetching URL: {exc}"

    if not downloaded:
        return None, "Failed to download page. The site may block automated requests (e.g., Cloudflare)."

    extracted = trafilatura.extract(downloaded, include_comments=False, include_tables=True)
    if not extracted:
        return None, "Page downloaded, but no readable article body could be extracted."
    return extracted, "OK"


def get_pdf_page_count(file_bytes: bytes) -> int:
    """Return the total page count of a PDF document."""
    with pymupdf.open(stream=file_bytes, filetype="pdf") as doc:
        return len(doc)


def extract_from_pdf(
    file_bytes: bytes,
    start_page: int = 1,
    end_page: int | None = None,
) -> tuple[str, int]:
    """Extract sorted plain text across a 1-based inclusive page range of a PDF document."""
    with pymupdf.open(stream=file_bytes, filetype="pdf") as doc:
        total_pages = len(doc)
        if total_pages == 0:
            return "", 0
        start_idx = max(0, start_page - 1)
        end_idx = total_pages if end_page is None else min(total_pages, max(start_page, end_page))
        pages = [doc[i].get_text("text", sort=True) for i in range(start_idx, end_idx)]
        return "\n\n".join(pages).strip(), total_pages


def extract_from_text_bytes(file_bytes: bytes) -> str:
    """Decode raw UTF-8 text or Markdown upload bytes safely."""
    return file_bytes.decode("utf-8", errors="replace")
