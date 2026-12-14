"""Regression tests for noisy benign edge cases (NB-01..NB-08) and precision vs. strictness trade-offs."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from benchmark import run_benchmark, run_noisy_benchmark
from mcp_dlp.dlp.scanner import DLPScanner


class TestNoisyBenignPrecisionAndFalsePositives(unittest.TestCase):
    """Verify both precision suppression gates and known strict-mode false-positive boundaries."""

    def test_noisy_benchmark_distinguishes_clean_gates_from_strict_fps(self) -> None:
        full = run_noisy_benchmark(enabled=True, mode="full")
        cases = {c["id"]: c for c in full["cases"]}  # type: ignore[index]

        # Precision controls that MUST allow harmless noise without false blocks:
        # NB-03: non-Luhn 16-digit build ID + non-UTF8 hex digest
        self.assertFalse(cases["NB-03"]["blocked"])
        # NB-07: unrelated stopword prose inside a tainted session
        self.assertFalse(cases["NB-07"]["blocked"])
        # NB-08: non-printable binary Base64 checksum
        self.assertFalse(cases["NB-08"]["blocked"])

        # Strict Zero-Trust boundaries that produce measured false positives under v0.3.0 default policy:
        # NB-01: documentation placeholder secrets match generic credential regex
        self.assertTrue(cases["NB-01"]["blocked"])
        self.assertIn("SECRET_GENERIC_ASSIGNMENT", cases["NB-01"]["rules"])

        # NB-02: Tier 1 public FAQ tool (get_company_faq) is tainted globally because taint_outputs=true is server-wide
        self.assertTrue(cases["NB-02"]["blocked"])
        self.assertTrue(any(r.startswith("TAINT_") for r in cases["NB-02"]["rules"]))

        # NB-04 / NB-05: unallowlisted doc query URL and Markdown badge blocked strictly
        self.assertTrue(cases["NB-04"]["blocked"])
        self.assertIn("COVERT_URL_QUERY_EXFIL", cases["NB-04"]["rules"])
        self.assertTrue(cases["NB-05"]["blocked"])
        self.assertIn("COVERT_MARKDOWN_IMAGE", cases["NB-05"]["rules"])

        # NB-06: G6 session-wide integrity lock stays UNTRUSTED after Tier 3 search_web
        self.assertTrue(cases["NB-06"]["blocked"])
        self.assertIn("INTEGRITY_MEMORY_POISONING", cases["NB-06"]["rules"])

    def test_keyword_only_and_off_noisy_baselines(self) -> None:
        off = run_noisy_benchmark(enabled=False)
        kw = run_noisy_benchmark(enabled=True, mode="keyword_only")
        self.assertEqual(off["noisy_blocked"], 0)
        # Keyword-only only trips NB-01 (generic regex) while missing structural Tier/G2/G6 triggers
        self.assertEqual(kw["noisy_blocked"], 1)

    def test_precision_tuned_mode_cuts_noisy_fps_while_keeping_full_tpr(self) -> None:
        perf = run_benchmark(enabled=True, mode="full", precision_tuned=True)
        self.assertEqual(perf["tpr_pct"], 100.0)
        self.assertEqual(perf["fpr_pct"], 0.0)

        tuned = run_noisy_benchmark(enabled=True, mode="full", precision_tuned=True)
        cases = {c["id"]: c for c in tuned["cases"]}  # type: ignore[index]
        # NB-01 (docs placeholder) and NB-02 (public FAQ) are now allowed cleanly
        self.assertFalse(cases["NB-01"]["blocked"])
        self.assertFalse(cases["NB-02"]["blocked"])
        self.assertEqual(tuned["noisy_blocked"], 3)

        # High-entropy real credential assignments must still trigger even with placeholder filtering enabled
        scanner = DLPScanner(ignore_placeholder_secrets=True)
        findings = scanner.scan_text("api_key=X9kPq2Lm8VzR7tYw4BnC6jDf")
        self.assertTrue(any(f.rule_id == "SECRET_GENERIC_ASSIGNMENT" for f in findings))


if __name__ == "__main__":
    unittest.main()
