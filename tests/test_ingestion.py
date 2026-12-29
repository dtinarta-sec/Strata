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


if __name__ == "__main__":
    unittest.main()
