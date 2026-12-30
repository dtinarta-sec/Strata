"""Tests for CTI ingestion helpers in ingestion.py."""

from __future__ import annotations

import unittest

import pymupdf

import ingestion


def _make_sample_pdf(page_texts: list[str]) -> bytes:
    doc = pymupdf.open()
    for text in page_texts:
        page = doc.new_page()
        page.insert_text((72, 72), text)
    pdf_bytes = doc.tobytes()
    doc.close()
    return pdf_bytes


class TestIngestion(unittest.TestCase):
    def test_validate_url_accepts_public_https(self) -> None:
        ok, msg = ingestion.validate_url("https://example.com/advisory/2026")
        self.assertTrue(ok)
        self.assertEqual(msg, "OK")

    def test_validate_url_rejects_bad_schemes_and_private_hosts(self) -> None:
        for bad_url in (
            "",
            "file:///C:/Windows/win.ini",
            "ftp://example.com/report.txt",
            "http://localhost:8080/admin",
            "http://127.0.0.1/internal",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/secret",
            "https://metadata.google.internal/computeMetadata/v1/",
        ):
            ok, _ = ingestion.validate_url(bad_url)
            self.assertFalse(ok, f"Expected URL to be blocked: {bad_url}")

    def test_pdf_page_count_and_page_range_extraction(self) -> None:
        pdf_bytes = _make_sample_pdf(["Page One Header", "Page Two Findings", "Page Three Appendix"])
        self.assertEqual(ingestion.get_pdf_page_count(pdf_bytes), 3)

        full_text, total = ingestion.extract_from_pdf(pdf_bytes)
        self.assertEqual(total, 3)
        self.assertIn("Page One Header", full_text)
        self.assertIn("Page Three Appendix", full_text)

        sliced, total_sliced = ingestion.extract_from_pdf(pdf_bytes, start_page=2, end_page=2)
        self.assertEqual(total_sliced, 3)
        self.assertIn("Page Two Findings", sliced)
        self.assertNotIn("Page One Header", sliced)
        self.assertNotIn("Page Three Appendix", sliced)

    def test_extract_from_text_bytes(self) -> None:
        raw = "Advisory summary — UTF-8 ok".encode("utf-8")
        self.assertEqual(ingestion.extract_from_text_bytes(raw), "Advisory summary — UTF-8 ok")

    def test_extract_images_from_html_filters_logos_and_supports_lazy_src(self) -> None:
        html = """
        <html>
          <body>
            <header><img src="/img/site-logo.png" alt="Site Logo" width="400" height="200"/></header>
            <nav><img src="/img/nav_banner.png" alt="Navigation" width="500" height="300"/></nav>
            <article>
              <img src="data:image/gif;base64,R0lGODlhAQABAAAAACw=" data-lazy-src="/uploads/process_tree.png" alt="Process Tree Screenshot" width="960" height="540" />
              <img data-src="https://cdn.example.com/figures/sysmon_event.webp" alt="Sysmon Event View" />
              <img src="/uploads/tiny_icon.png" alt="Step diagram" width="64" height="64" />
              <img src="/uploads/vector_badge.svg" alt="Diagram" width="400" height="300" />
              <img src="/uploads/author_avatar.jpg" alt="Author Photo" width="300" height="300" />
              <img src="http://127.0.0.1/internal_panel.png" alt="Localhost leak" width="800" height="400" />
            </article>
            <footer><img src="/uploads/footer_chart.png" alt="Footer" width="800" height="400"/></footer>
          </body>
        </html>
        """
        candidates = ingestion.extract_images_from_html(html, "https://research.example.com/posts/case-1")
        urls = [c["url"] for c in candidates]
        self.assertEqual(
            urls,
            [
                "https://research.example.com/uploads/process_tree.png",
                "https://cdn.example.com/figures/sysmon_event.webp",
            ],
        )
        self.assertEqual(candidates[0]["alt"], "Process Tree Screenshot")
        self.assertEqual(candidates[0]["filename"], "process_tree.png")

    def test_detect_image_mime_and_render_pdf_pages_as_images(self) -> None:
        png_stub = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        jpg_stub = b"\xff\xd8\xff\xe0" + b"\x00" * 32
        webp_stub = b"RIFF\x24\x00\x00\x00WEBP" + b"\x00" * 20

        self.assertEqual(ingestion.detect_image_mime(png_stub), "image/png")
        self.assertEqual(ingestion.detect_image_mime(jpg_stub), "image/jpeg")
        self.assertEqual(ingestion.detect_image_mime(webp_stub), "image/webp")
        self.assertIsNone(ingestion.detect_image_mime(b"short"))
        self.assertIsNone(ingestion.detect_image_mime(b"plain text bytes not an image"))

        pdf_bytes = _make_sample_pdf(["Page 1", "Page 2", "Page 3", "Page 4"])
        rendered = ingestion.render_pdf_pages_as_images(pdf_bytes, start_page=2, end_page=4, max_pages=2, dpi=96)
        self.assertEqual(len(rendered), 2)
        self.assertEqual([p_no for p_no, _, _ in rendered], [2, 3])
        for _, png_bytes, mime in rendered:
            self.assertEqual(mime, "image/png")
            self.assertTrue(png_bytes.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_download_image_bytes_enforces_ssrf_guardrails(self) -> None:
        raw, mime, msg = ingestion.download_image_bytes("http://127.0.0.1/secret.png")
        self.assertIsNone(raw)
        self.assertEqual(mime, "")
        self.assertIn("Blocked", msg)

    def test_upgrade_image_url_strips_blurred_lqip_transforms(self) -> None:
        # Wix SSR blurred placeholder -> full-resolution raw PNG
        wix_blur = (
            "https://static.wixstatic.com/media/5cad07_c2a99ce264b942f591e3e4ad0d5fce07~mv2.png"
            "/v1/fill/w_147,h_84,al_c,q_80,usm_0.66_1.00_0.01,blur_2,enc_avif,quality_auto/"
            "5cad07_c2a99ce264b942f591e3e4ad0d5fce07~mv2.png"
        )
        self.assertEqual(
            ingestion.upgrade_image_url(wix_blur),
            "https://static.wixstatic.com/media/5cad07_c2a99ce264b942f591e3e4ad0d5fce07~mv2.png",
        )

        # Medium low-res SSR placeholder -> 1400px crisp asset
        self.assertEqual(
            ingestion.upgrade_image_url("https://miro.medium.com/v2/resize:fit:60/blur:10/1*demo.png"),
            "https://miro.medium.com/v2/resize:fit:1400/1*demo.png",
        )

        # Substack CDN low-width fetch -> 1456px
        self.assertEqual(
            ingestion.upgrade_image_url(
                "https://substackcdn.com/image/fetch/w_424,c_limit,f_auto/https%3A%2F%2Fimg.example.com%2Fshot.png"
            ),
            "https://substackcdn.com/image/fetch/w_1456,c_limit,f_auto/https%3A%2F%2Fimg.example.com%2Fshot.png",
        )

        # WordPress Jetpack downsized query -> full original
        self.assertEqual(
            ingestion.upgrade_image_url("https://i0.wp.com/blog.example.com/shot.png?w=300&resize=300,180"),
            "https://i0.wp.com/blog.example.com/shot.png",
        )

        # Squarespace low format -> 2500w
        self.assertEqual(
            ingestion.upgrade_image_url("https://images.squarespace-cdn.com/content/v1/demo/shot.png?format=100w"),
            "https://images.squarespace-cdn.com/content/v1/demo/shot.png?format=2500w",
        )

        # Next.js /_next/image proxy -> unwrapped original URL
        self.assertEqual(
            ingestion.upgrade_image_url(
                "https://blog.example.com/_next/image?url=https%3A%2F%2Fcdn.example.com%2Ffull.png&w=64&q=75"
            ),
            "https://cdn.example.com/full.png",
        )

    def test_extract_images_from_html_prefers_full_res_srcset_anchor_and_wix(self) -> None:
        html = """
        <article>
          <a href="https://blog.example.com/uploads/full_cmd.png">
            <img src="https://blog.example.com/uploads/thumb_cmd-300x160.png" alt="Command Output" />
          </a>
          <img
            src="https://substackcdn.com/image/fetch/w_424,c_limit,f_auto/https%3A%2F%2Fa.example.com%2Ftree.png"
            srcset="https://substackcdn.com/image/fetch/w_424,c_limit,f_auto/https%3A%2F%2Fa.example.com%2Ftree.png 424w, https://substackcdn.com/image/fetch/w_1456,c_limit,f_auto/https%3A%2F%2Fa.example.com%2Ftree.png 1456w"
            alt="Process Tree"
          />
          <img
            width="147"
            height="84"
            src="https://static.wixstatic.com/media/5cad07_abc~mv2.png/v1/fill/w_147,h_84,blur_2,enc_avif/5cad07_abc~mv2.png"
            alt="BITS Job Capture"
          />
        </article>
        """
        candidates = ingestion.extract_images_from_html(html, "https://blog.example.com/post/1")
        urls = [c["url"] for c in candidates]
        self.assertEqual(
            urls,
            [
                "https://blog.example.com/uploads/full_cmd.png",
                "https://substackcdn.com/image/fetch/w_1456,c_limit,f_auto/https%3A%2F%2Fa.example.com%2Ftree.png",
                "https://static.wixstatic.com/media/5cad07_abc~mv2.png",
            ],
        )


if __name__ == "__main__":
    unittest.main()
