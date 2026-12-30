"""CTI report ingestion helpers for URLs, PDFs, text files, and demo content."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse, urlunparse

import lxml.html
import pymupdf
import requests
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


_DECORATIVE_IMG_PATTERNS = re.compile(
    r"(?:logo|favicon|avatar|gravatar|icon|emoji|badge|button|sprite|pixel|tracker|advert|banner[-_]?ad|social|share|author|profile)",
    flags=re.IGNORECASE,
)
_SUPPORTED_IMAGE_MIMES = {"image/png", "image/jpeg", "image/webp"}
_IMAGE_REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,image/avif,image/webp,image/png,image/jpeg,*/*;q=0.8",
}


def detect_image_mime(
    raw_bytes: bytes,
    fallback_name: str = "",
    content_type: str = "",
) -> str | None:
    """Detect supported raster image MIME type from magic bytes, Content-Type, or filename."""
    if not raw_bytes or len(raw_bytes) < 12:
        return None
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw_bytes.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        return "image/webp"

    ct = (content_type or "").split(";")[0].strip().lower()
    if ct == "image/jpg":
        ct = "image/jpeg"
    if ct in _SUPPORTED_IMAGE_MIMES:
        return ct

    ext = Path(fallback_name or "").suffix.lower()
    if ext == ".png":
        return "image/png"
    if ext in {".jpg", ".jpeg"}:
        return "image/jpeg"
    if ext == ".webp":
        return "image/webp"
    return None


_SRCSET_ENTRY_RE = re.compile(
    r"(\S+)\s+(\d+(?:\.\d+)?[wx])(?:\s*,\s*|\s*$)|(\S+?)(?:,\s+|\s*$)"
)
_RASTER_EXT_RE = re.compile(r"\.(?:png|jpe?g|webp)(?:$|[?#])", flags=re.IGNORECASE)
_WIX_MEDIA_TRANSFORM_RE = re.compile(
    r"^(https?://static\.wixstatic\.com/media/[^/?#]+)/v1/.*$",
    flags=re.IGNORECASE,
)


def _parse_int_dim(raw_val: str | None) -> int | None:
    if not raw_val:
        return None
    m = re.match(r"^\s*(\d+)", str(raw_val))
    return int(m.group(1)) if m else None


def _pick_largest_srcset_url(srcset_val: str) -> str:
    """Return the highest-resolution URL from an HTML srcset attribute (safe with commas in CDN paths)."""
    if not srcset_val or not srcset_val.strip():
        return ""
    best_url = ""
    best_score = -1.0
    for match in _SRCSET_ENTRY_RE.finditer(srcset_val.strip()):
        cand_url = (match.group(1) or match.group(3) or "").strip()
        desc = (match.group(2) or "").strip().lower()
        if not cand_url or cand_url.lower().startswith("data:"):
            continue
        score = 1.0
        if desc.endswith("w"):
            score = float(desc[:-1])
        elif desc.endswith("x"):
            score = float(desc[:-1]) * 1000.0
        if score >= best_score:
            best_score = score
            best_url = cand_url
    return best_url


def upgrade_image_url(url: str, base_url: str = "") -> str:
    """Upgrade known CDN low-res / blurred LQIP placeholder URLs (Wix, Medium, Substack, WP, Next.js) to full resolution."""
    cleaned = (url or "").strip()
    if not cleaned:
        return ""

    # 1. Wix static media: strip `/v1/fill/w_147,h_84,...,blur_2,enc_avif/...` to load the raw full-res original
    wix_match = _WIX_MEDIA_TRANSFORM_RE.match(cleaned)
    if wix_match:
        return wix_match.group(1)

    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""

    # 2. Next.js image proxy: unwrap `/_next/image?url=...&w=64&q=75`
    if path.rstrip("/").endswith("/_next/image") and parsed.query:
        q_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        q_dict = dict(q_pairs)
        inner_url = unquote(q_dict.get("url", "")).strip()
        if inner_url:
            if inner_url.lower().startswith(("http://", "https://")):
                return upgrade_image_url(inner_url, base_url=base_url)
            if base_url and inner_url.startswith("/"):
                return upgrade_image_url(urljoin(base_url, inner_url), base_url=base_url)

    # 3. Medium (`miro.medium.com`): upgrade tiny SSR placeholder `resize:fit:60` / `/max/60/` and strip blur
    if host.endswith("miro.medium.com"):
        new_path = re.sub(r"/blur:\d+", "", path)
        new_path = re.sub(
            r"resize:fit:(\d+)",
            lambda m: f"resize:fit:{max(int(m.group(1)), 1400)}",
            new_path,
        )
        new_path = re.sub(
            r"/max/(\d+)/",
            lambda m: f"/max/{max(int(m.group(1)), 1400)}/",
            new_path,
        )
        if new_path != path:
            return urlunparse(parsed._replace(path=new_path))

    # 4. Substack CDN (`substackcdn.com/image/fetch/...`): strip blur & upgrade low width
    if host.endswith("substackcdn.com") and "/image/fetch/" in path:
        new_path = re.sub(r"e_blur[^/,]*,?", "", path)
        new_path = re.sub(
            r"(?<=[/,])w_(\d+)(?=[/,])",
            lambda m: f"w_{max(int(m.group(1)), 1456)}",
            new_path,
        )
        if new_path != path:
            return urlunparse(parsed._replace(path=new_path))

    # 5. Squarespace CDN: upgrade low `?format=100w` thumbnails to `2500w`
    if host.endswith("squarespace-cdn.com") and parsed.query:
        q_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        changed = False
        new_pairs: list[tuple[str, str]] = []
        for k, v in q_pairs:
            m_fmt = re.fullmatch(r"(\d+)w", v.strip(), flags=re.IGNORECASE) if k.lower() == "format" else None
            if m_fmt and int(m_fmt.group(1)) < 1200:
                new_pairs.append((k, "2500w"))
                changed = True
            else:
                new_pairs.append((k, v))
        if changed:
            return urlunparse(parsed._replace(query=urlencode(new_pairs)))

    # 6. Cloudinary: strip blur transforms (`e_blur:...`)
    if host.endswith("res.cloudinary.com") and "/upload/" in path and "e_blur" in path:
        new_path = re.sub(r",?e_blur[^/,]*", "", path)
        new_path = new_path.replace("/,", "/").replace("//", "/")
        return urlunparse(parsed._replace(path=new_path))

    # 7. WordPress / Jetpack (`?w=300`, `?resize=300,200`, `?fit=...`): remove downsizing query params
    if parsed.query:
        q_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        has_downsize = any(
            k.lower() in {"resize", "fit"}
            or (k.lower() == "w" and v.isdigit() and int(v) < 900)
            for k, v in q_pairs
        )
        if has_downsize:
            kept = [(k, v) for k, v in q_pairs if k.lower() not in {"w", "h", "resize", "fit", "quality", "strip"}]
            return urlunparse(parsed._replace(query=urlencode(kept)))

    return cleaned


def _resolve_best_img_src(img: Any) -> str:
    """Resolve the highest-resolution image source URL from an <img> element, its <picture>, or wrapping <a>."""
    # 1. Wrapping <a href=".../full_screenshot.png"> (common on WordPress / DFIR blogs)
    parent = img.getparent()
    if parent is not None and getattr(parent, "tag", "").lower() == "a":
        href = (parent.get("href") or "").strip()
        if href and not href.lower().startswith("data:") and _RASTER_EXT_RE.search(href):
            return href

    # 2. Explicit original/full-res attributes (WordPress Jetpack, Lightbox plugins)
    for attr in ("data-orig-file", "data-full-url", "data-large-file", "data-original"):
        val = (img.get(attr) or "").strip()
        if val and not val.lower().startswith("data:"):
            return val

    # 3. Highest-resolution candidate from data-srcset / srcset / parent <picture><source>
    for attr in ("data-srcset", "srcset"):
        best = _pick_largest_srcset_url(img.get(attr) or "")
        if best:
            return best
    if parent is not None and getattr(parent, "tag", "").lower() == "picture":
        for source in parent.xpath("./source"):
            stype = (source.get("type") or "").lower()
            if "avif" in stype:
                continue  # Prefer PNG/JPEG/WebP sources over AVIF for vision compatibility
            best = _pick_largest_srcset_url(source.get("data-srcset") or source.get("srcset") or "")
            if best:
                return best

    # 4. Lazy-loaded and standard src attributes
    for attr in ("data-src", "data-lazy-src", "src"):
        val = (img.get(attr) or "").strip()
        if val and not val.lower().startswith("data:"):
            return val
    return ""


def extract_images_from_html(
    html_text: str,
    base_url: str,
    max_images: int = 12,
) -> list[dict[str, str]]:
    """Extract candidate technical screenshot URLs from an article's HTML body (filtering logos/icons)."""
    if not html_text or not html_text.strip():
        return []
    try:
        doc = lxml.html.fromstring(html_text)
    except Exception:
        return []

    # Prefer main article container to avoid sidebar/nav/footer clutter
    roots = doc.xpath("//article") or doc.xpath("//main") or doc.xpath("//body") or [doc]
    root = roots[0]

    seen_urls: set[str] = set()
    candidates: list[dict[str, str]] = []

    for img in root.xpath(".//img"):
        # Skip images inside nav, header, footer, or aside tags
        if img.xpath("ancestor::nav | ancestor::header | ancestor::footer | ancestor::aside"):
            continue

        raw_src = _resolve_best_img_src(img)
        if not raw_src:
            continue

        joined_url = urljoin(base_url, raw_src)
        abs_url = upgrade_image_url(joined_url, base_url=base_url)
        was_upgraded = abs_url != joined_url
        if abs_url in seen_urls:
            continue

        ok_url, _ = validate_url(abs_url)
        if not ok_url:
            continue

        parsed = urlparse(abs_url)
        path_lower = (parsed.path or "").lower()
        if path_lower.endswith((".svg", ".ico", ".gif")):
            continue

        alt_text = re.sub(r"\s+", " ", (img.get("alt") or "").strip())
        fname = Path(parsed.path).name or "screenshot.png"

        # Filter obvious decorative assets by filename or alt text
        if _DECORATIVE_IMG_PATTERNS.search(fname) or _DECORATIVE_IMG_PATTERNS.search(alt_text):
            continue

        # Filter explicit tiny dimensions (unless URL was upgraded from a CDN LQIP placeholder)
        if not was_upgraded:
            w = _parse_int_dim(img.get("width"))
            h = _parse_int_dim(img.get("height"))
            if (w is not None and w < 180) or (h is not None and h < 100):
                continue

        seen_urls.add(abs_url)
        candidates.append(
            {
                "url": abs_url,
                "alt": alt_text[:120],
                "filename": fname[:80],
            }
        )
        if len(candidates) >= max_images:
            break

    return candidates


def extract_images_from_url(
    url: str,
    max_images: int = 12,
) -> tuple[list[dict[str, str]], str]:
    """Fetch a public report URL locally and discover candidate technical screenshots in its article body."""
    is_safe, validation_msg = validate_url(url)
    if not is_safe:
        return [], validation_msg

    try:
        resp = requests.get(url.strip(), headers=_IMAGE_REQUEST_HEADERS, timeout=15)
        resp.raise_for_status()
        candidates = extract_images_from_html(resp.text, resp.url or url.strip(), max_images=max_images)
        return candidates, "OK"
    except Exception as exc:
        return [], f"Could not scan webpage images: {exc}"


def download_image_bytes(
    image_url: str,
    max_bytes: int = 8 * 1024 * 1024,
    min_bytes: int = 4096,
) -> tuple[bytes | None, str, str]:
    """Download a public screenshot image safely with SSRF guardrails, size bounds, and MIME verification."""
    is_safe, validation_msg = validate_url(image_url)
    if not is_safe:
        return None, "", validation_msg

    try:
        resp = requests.get(image_url.strip(), headers=_IMAGE_REQUEST_HEADERS, timeout=15)
        resp.raise_for_status()
        raw = resp.content
    except Exception as exc:
        return None, "", f"Image download failed: {exc}"

    if len(raw) < min_bytes:
        return None, "", "Image too small (likely an icon or tracking pixel)."
    if len(raw) > max_bytes:
        return None, "", f"Image exceeds {max_bytes // (1024 * 1024)} MB limit."

    mime = detect_image_mime(
        raw,
        fallback_name=urlparse(image_url).path,
        content_type=resp.headers.get("Content-Type", ""),
    )
    if not mime:
        return None, "", "Unsupported image format (expected PNG, JPEG, or WebP)."
    return raw, mime, "OK"


def render_pdf_pages_as_images(
    file_bytes: bytes,
    start_page: int = 1,
    end_page: int | None = None,
    max_pages: int = 6,
    dpi: int = 150,
) -> list[tuple[int, bytes, str]]:
    """Render selected 1-based PDF pages to PNG bytes for multimodal screenshot/diagram reading."""
    rendered: list[tuple[int, bytes, str]] = []
    with pymupdf.open(stream=file_bytes, filetype="pdf") as doc:
        total = len(doc)
        if total == 0:
            return []
        s_idx = max(0, start_page - 1)
        e_idx = total if end_page is None else min(total, max(start_page, end_page))
        for p_idx in range(s_idx, min(e_idx, s_idx + max_pages)):
            png_bytes = doc[p_idx].get_pixmap(dpi=dpi).tobytes("png")
            rendered.append((p_idx + 1, png_bytes, "image/png"))
    return rendered
