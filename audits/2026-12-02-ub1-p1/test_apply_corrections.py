#!/usr/bin/env python3
"""Unit tests for Issue #47 UB1-2026.11-v2 remediation script (B-ARCH-11 / B-TEST-7 / D-4 / A-U1 / A-U2 / C-L8)."""

from __future__ import annotations

import csv
import io
import os
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import apply_corrections as mod

HERE = Path(__file__).resolve().parent


class TestApplyCorrections(unittest.TestCase):
    def test_validate_hub_url(self) -> None:
        self.assertEqual(mod.validate_hub_url("https://aiwatchdogs.in/"), "https://aiwatchdogs.in")
        self.assertEqual(mod.validate_hub_url("http://127.0.0.1:8000/"), "http://127.0.0.1:8000")
        with self.assertRaises(ValueError):
            mod.validate_hub_url("http://aiwatchdogs.in")
        with self.assertRaises(ValueError):
            mod.validate_hub_url("ftp://aiwatchdogs.in")

    def test_all_14_revise_figures_update_title_and_canonical_ub1_keys(self) -> None:
        titles = mod.load_published_titles(HERE / "published.jsonl")
        evidence = mod.load_manifest_evidence(HERE / "manifest.jsonl")
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))

        revise_rows = [r for r in rows if r["action"] == "revise_figures"]
        self.assertEqual(len(revise_rows), 14)

        for row in revise_rows:
            fid = row["finding_id"]
            orig_title = titles.get(fid)
            self.assertIsNotNone(orig_title, f"missing published title for {fid}")
            payload = mod.build_payload(row, evidence.get(fid), "editorial-desk", orig_title)

            # D-4: updated_title must be present and reflect v2 shortfall pct
            updated_title = str(payload.get("updated_title") or "")
            expected_pct = f"{float(row['v2_gap_pct']):.1f}%"
            self.assertIn(expected_pct, updated_title, f"title not updated for {fid}: {updated_title}")
            self.assertNotEqual(updated_title, orig_title, f"title unchanged for {fid}")

            # A-U2: updated_anomaly_metrics must use canonical UB1 keys (never *_crore)
            metrics = payload.get("updated_anomaly_metrics")
            self.assertIsInstance(metrics, dict)
            assert isinstance(metrics, dict)
            for canonical_key in ("budget_estimate", "revised_estimate", "actual", "unspent", "unspent_pct"):
                self.assertIn(canonical_key, metrics, f"missing {canonical_key} for {fid}")
            for bad_key in ("budget_estimate_crore", "revised_estimate_crore", "actual_crore", "unspent_crore"):
                self.assertNotIn(bad_key, metrics, f"legacy key {bad_key} must not be sent for {fid}")

            # Specific National Ganga Plan regression check from D-4
            if fid == "fnd-98d6040d5493":
                self.assertIn("40.1% below the budget estimate", updated_title)
                self.assertNotIn("51.9%", updated_title)
                self.assertAlmostEqual(float(metrics["unspent"]), 1603.9, places=2)

    def test_finding_matches_payload_detects_stale_pre_fix_corrections(self) -> None:
        titles = mod.load_published_titles(HERE / "published.jsonl")
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            ganga = next(r for r in csv.DictReader(fh) if r["finding_id"] == "fnd-98d6040d5493")
        payload = mod.build_payload(ganga, None, "editorial-desk", titles["fnd-98d6040d5493"])

        # Pre-fix finding has #47 marker in corrections, but still shows 51.9% title & old metrics -> MUST NOT skip!
        stale_live = {
            "id": "fnd-98d6040d5493",
            "status": "corrected",
            "title": titles["fnd-98d6040d5493"],
            "summary": "old summary",
            "monetary_exposure_inr": 20776800000.0,
            "anomaly_metrics": {"budget_estimate": 4000.0, "actual": 1922.32, "unspent": 2077.68, "unspent_pct": 51.94},
            "corrections": [{"summary": f"Corrected under {mod.MARKER}"}],
        }
        self.assertFalse(mod.finding_matches_payload(stale_live, payload))

        # Converged finding matches title, summary, canonical UB1 metrics, exposure, and non-held RTI draft -> SKIP!
        converged = {
            "id": "fnd-98d6040d5493",
            "status": "corrected",
            "title": payload["updated_title"],
            "summary": payload["updated_summary"],
            "monetary_exposure_inr": payload["updated_monetary_exposure_inr"],
            "anomaly_metrics": {
                **payload["updated_anomaly_metrics"],
                "line_key": "19.01",
                "unit": "crore",
            },
            "rti_draft": {"status": "draft"},
            "corrections": [{"summary": payload["summary"]}],
        }
        self.assertTrue(mod.finding_matches_payload(converged, payload))

    def test_destructive_guardrails_block_apply_without_opt_in(self) -> None:
        buf_err = io.StringIO()
        with mock.patch.dict(os.environ, {"AIWATCHDOGS_ADMIN_SECRET": "x" * 24}, clear=False):
            os.environ.pop("AIWATCHDOGS_ALLOW_DESTRUCTIVE", None)
            with redirect_stderr(buf_err):
                rc1 = mod.main(["--apply"])
            self.assertEqual(rc1, 2)
            self.assertIn("--i-understand", buf_err.getvalue())

            buf_err2 = io.StringIO()
            with redirect_stderr(buf_err2):
                rc2 = mod.main(["--apply", "--i-understand"])
            self.assertEqual(rc2, 2)
            self.assertIn("AIWATCHDOGS_ALLOW_DESTRUCTIVE=1", buf_err2.getvalue())

    def test_dry_run_succeeds_across_all_32_rows(self) -> None:
        buf_out = io.StringIO()
        with redirect_stdout(buf_out):
            rc = mod.main([])
        self.assertEqual(rc, 0)
        out = buf_out.getvalue()
        self.assertIn("DRY-RUN summary: total=32", out)
        self.assertIn("revise_figures=14", out)


if __name__ == "__main__":
    unittest.main()
