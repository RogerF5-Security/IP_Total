"""Regresión de seguridad: el reporte HTML de IPtoOS escapa los datos del objetivo.

Ejecutar: python -B -m unittest discover -s tests -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import IPtoOS  # noqa: E402

PAYLOAD = "<img src=x onerror=alert(1)>"


class IPtoOSReportTests(unittest.TestCase):
    def test_target_controlled_cells_are_escaped(self):
        # (ip, hostname PTR, ttl, os, hops, services, status)
        row = ("203.0.113.7", PAYLOAD + ".example", 52, "Linux" + PAYLOAD, 12, "22/SSH [" + PAYLOAD + "]", "ok")
        page = IPtoOS.build_html_report([row], "2026-11-30 10:00:00")
        self.assertNotIn("<img", page)
        self.assertEqual(page.count("&lt;img src=x onerror=alert(1)&gt;"), 3)
        self.assertIn("class='badge linux'", page)

    def test_report_declares_restrictive_csp(self):
        page = IPtoOS.build_html_report([], "2026-11-30 10:00:00")
        self.assertIn("default-src 'none'", page)
        self.assertNotIn("<script", page)


if __name__ == "__main__":
    unittest.main()
