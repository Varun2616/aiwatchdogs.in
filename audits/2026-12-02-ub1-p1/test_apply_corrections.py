#!/usr/bin/env python3
"""Unit tests for Issue #47 UB1-2026.11-v2 remediation script (B-ARCH-11 / B-TEST-7 / D-4 / A-U1 / A-U2 / C-L8)."""

from __future__ import annotations

import csv
import email.message
import io
import os
import sys
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import apply_corrections as mod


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
        v2_metrics_map = mod.load_manifest_v2_metrics(HERE / "manifest.jsonl")
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))

        revise_rows = [r for r in rows if r["action"] == "revise_figures"]
        self.assertEqual(len(revise_rows), 14)

        for row in revise_rows:
            fid = row["finding_id"]
            orig_title = titles.get(fid)
            self.assertIsNotNone(orig_title, f"missing published title for {fid}")
            v2_m = v2_metrics_map.get(fid)
            self.assertIsNotNone(v2_m, f"missing manifest v2.metrics for {fid}")
            payload = mod.build_payload(
                row,
                evidence.get(fid),
                "editorial-desk",
                orig_title,
                v2_metrics=v2_m,
            )

            # D-4: updated_title must be present and reflect v2 shortfall pct
            updated_title = str(payload.get("updated_title") or "")
            expected_pct = f"{float(row['v2_gap_pct']):.1f}%"
            self.assertIn(expected_pct, updated_title, f"title not updated for {fid}: {updated_title}")
            self.assertNotEqual(updated_title, orig_title, f"title unchanged for {fid}")

            # A-U2 + F006: updated_anomaly_metrics must use canonical UB1 keys including rows_added and revised_cut
            metrics = payload.get("updated_anomaly_metrics")
            self.assertIsInstance(metrics, dict)
            assert isinstance(metrics, dict)
            for canonical_key in (
                "budget_estimate",
                "revised_estimate",
                "actual",
                "unspent",
                "unspent_pct",
                "rows_added",
                "revised_cut",
            ):
                self.assertIn(canonical_key, metrics, f"missing {canonical_key} for {fid}")
            for bad_key in ("budget_estimate_crore", "revised_estimate_crore", "actual_crore", "unspent_crore"):
                self.assertNotIn(bad_key, metrics, f"legacy key {bad_key} must not be sent for {fid}")

            assert isinstance(v2_m, dict)
            self.assertEqual(metrics["rows_added"], v2_m["rows_added"], f"rows_added mismatch for {fid}")
            self.assertAlmostEqual(
                float(metrics["revised_cut"]),  # type: ignore[arg-type]
                round(float(row["v2_budget_estimate_crore"]) - float(row["v2_revised_estimate_crore"]), 2),
                places=2,
            )

            # Specific National Ganga Plan regression check from D-4
            if fid == "fnd-98d6040d5493":
                self.assertIn("40.1% below the budget estimate", updated_title)
                self.assertNotIn("51.9%", updated_title)
                self.assertAlmostEqual(float(metrics["unspent"]), 1603.9, places=2)
                self.assertEqual(metrics["rows_added"], 2)
                self.assertAlmostEqual(float(metrics["revised_cut"]), 1600.0, places=2)

            # Specific F006 regression check (fnd-0c026369196a: rows_added 2 -> 1, revised_cut 66.0 -> 57.0)
            if fid == "fnd-0c026369196a":
                self.assertEqual(metrics["rows_added"], 1)
                self.assertAlmostEqual(float(metrics["revised_cut"]), 57.0, places=2)

    def test_finding_matches_payload_detects_stale_pre_fix_corrections(self) -> None:
        titles = mod.load_published_titles(HERE / "published.jsonl")
        v2_metrics_map = mod.load_manifest_v2_metrics(HERE / "manifest.jsonl")
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        ganga = next(r for r in rows if r["finding_id"] == "fnd-98d6040d5493")
        payload = mod.build_payload(
            ganga,
            None,
            "editorial-desk",
            titles["fnd-98d6040d5493"],
            v2_metrics=v2_metrics_map.get("fnd-98d6040d5493"),
        )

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

        # F006: Stale rows_added or revised_cut (even if headline 5 figures match) MUST NOT skip!
        row_0c02 = next(r for r in rows if r["finding_id"] == "fnd-0c026369196a")
        payload_0c02 = mod.build_payload(
            row_0c02,
            None,
            "editorial-desk",
            titles["fnd-0c026369196a"],
            v2_metrics=v2_metrics_map.get("fnd-0c026369196a"),
        )
        stale_derived = {
            "id": "fnd-0c026369196a",
            "status": "corrected",
            "title": payload_0c02["updated_title"],
            "summary": payload_0c02["updated_summary"],
            "monetary_exposure_inr": payload_0c02["updated_monetary_exposure_inr"],
            "anomaly_metrics": {
                **payload_0c02["updated_anomaly_metrics"],
                "rows_added": 2,
                "revised_cut": 66.0,
            },
            "rti_draft": {"status": "draft"},
            "corrections": [{"summary": payload_0c02["summary"]}],
        }
        self.assertFalse(mod.finding_matches_payload(stale_derived, payload_0c02))
        converged_0c02 = {
            **stale_derived,
            "anomaly_metrics": dict(payload_0c02["updated_anomaly_metrics"]),  # type: ignore[arg-type]
        }
        self.assertTrue(mod.finding_matches_payload(converged_0c02, payload_0c02))

    def test_f045_malformed_numeric_cells_fail_fast(self) -> None:
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            ganga = next(r for r in csv.DictReader(fh) if r["finding_id"] == "fnd-98d6040d5493")

        for bad_col, bad_val in (
            ("v2_revised_estimate_crore", "not-a-number"),
            ("v2_actual_crore", ""),
            ("v2_gap_crore", "NaN"),
            ("v2_budget_estimate_crore", "inf"),
        ):
            bad_row = dict(ganga)
            bad_row[bad_col] = bad_val
            with self.assertRaises(ValueError):
                mod.build_payload(bad_row, None, "editorial-desk", "title")

    def test_f121_dual_evidence_urls_in_payload_and_details(self) -> None:
        evidence = mod.load_manifest_evidence(HERE / "manifest.jsonl")
        titles = mod.load_published_titles(HERE / "published.jsonl")
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))

        two_url_count = 0
        one_url_count = 0
        for row in rows:
            fid = row["finding_id"]
            urls = evidence.get(fid, [])
            self.assertGreaterEqual(len(urls), 1, f"missing evidence URLs for {fid}")
            payload = mod.build_payload(row, urls, "editorial-desk", titles.get(fid))
            self.assertEqual(payload["source_evidence_url"], urls[0])
            self.assertEqual(payload["evidence_urls"], urls)
            for u in urls:
                self.assertIn(u, str(payload["details"]), f"details missing URL {u} for {fid}")
            if len(urls) >= 2:
                two_url_count += 1
                self.assertEqual(payload["secondary_evidence_url"], urls[1])
            else:
                one_url_count += 1
                self.assertIsNone(payload["secondary_evidence_url"])

        self.assertEqual(two_url_count, 28)
        self.assertEqual(one_url_count, 4)

    def test_f124_unmatched_finding_id_fails_nonzero(self) -> None:
        buf_out = io.StringIO()
        buf_err = io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            rc = mod.main([
                "--finding-id",
                "fnd-98d6040d5493",
                "--finding-id",
                "fnd-does-not-exist",
            ])
        self.assertEqual(rc, 1)
        self.assertIn("fnd-does-not-exist", buf_err.getvalue())
        self.assertEqual(buf_out.getvalue(), "")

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

    def test_io05_redirects_refused_to_protect_admin_secret(self) -> None:
        handler = mod._NoRedirectHandler()
        req = urllib.request.Request(
            "https://www.aiwatchdogs.in/api/admin/findings/fnd-98d6040d5493/correction",
            data=b"{}",
            method="POST",
            headers={"Authorization": "Bearer super-secret-admin-token"},
        )
        hdrs = email.message.Message()
        hdrs["Location"] = "http://evil.example/capture"
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.http_error_302(req, io.BytesIO(b""), 301, "Moved Permanently", hdrs)
        try:
            self.assertEqual(ctx.exception.code, 301)
            self.assertIn("Refusing HTTP 301 redirect", str(ctx.exception))
        finally:
            ctx.exception.close()

        # Verify post_correction uses _NO_REDIRECT_OPENER (never raw urllib.request.urlopen)
        err_301 = urllib.error.HTTPError(
            "https://www.aiwatchdogs.in/api/admin/findings/fnd-1/correction",
            301,
            "Refusing HTTP 301 redirect",
            hdrs,
            io.BytesIO(b""),
        )
        with mock.patch.object(
            mod._NO_REDIRECT_OPENER,
            "open",
            side_effect=err_301,
        ) as mocked_open:
            try:
                with self.assertRaises(urllib.error.HTTPError):
                    mod.post_correction("https://www.aiwatchdogs.in", "x" * 24, "fnd-1", {"summary": "test"})
                mocked_open.assert_called_once()
            finally:
                err_301.close()

    def test_io06_stale_retraction_missing_evidence_urls_or_rti_hold_not_skipped(self) -> None:
        evidence = mod.load_manifest_evidence(HERE / "manifest.jsonl")
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        retract_row = next(r for r in rows if r["action"] == "below_threshold")
        fid = retract_row["finding_id"]
        urls = evidence[fid]
        self.assertGreaterEqual(len(urls), 2)
        payload = mod.build_payload(retract_row, urls, "editorial-desk")

        # Stale pre-F121 retraction with only primary URL -> MUST NOT skip
        stale_single_url = {
            "id": fid,
            "status": "retracted",
            "rti_draft": {"status": "editorial_hold"},
            "corrections": [{"summary": payload["summary"], "source_evidence_url": urls[0]}],
        }
        self.assertFalse(mod.finding_matches_payload(stale_single_url, payload))

        # Stale retraction whose RTI draft is still active (not editorial_hold) -> MUST NOT skip
        stale_unheld_rti = {
            "id": fid,
            "status": "retracted",
            "rti_draft": {"status": "draft"},
            "corrections": [{"summary": payload["summary"], "evidence_urls": urls}],
        }
        self.assertFalse(mod.finding_matches_payload(stale_unheld_rti, payload))

        # Fully converged retraction (all evidence URLs + editorial_hold) -> SKIP
        converged = {
            "id": fid,
            "status": "retracted",
            "rti_draft": {"status": "editorial_hold"},
            "corrections": [
                {
                    "summary": payload["summary"],
                    "source_evidence_url": urls[0],
                    "secondary_evidence_url": urls[1],
                    "evidence_urls": urls,
                }
            ],
        }
        self.assertTrue(mod.finding_matches_payload(converged, payload))

    def test_io06_below_threshold_malformed_numeric_cells_fail_fast(self) -> None:
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            bt_row = next(r for r in csv.DictReader(fh) if r["action"] == "below_threshold")
        for bad_col, bad_val in (
            ("v2_budget_estimate_crore", "NaN"),
            ("v2_revised_estimate_crore", "not-a-number"),
            ("v2_actual_crore", ""),
            ("v2_gap_crore", "inf"),
            ("v2_gap_pct", "-inf"),
        ):
            bad = dict(bt_row)
            bad[bad_col] = bad_val
            with self.assertRaises(ValueError):
                mod.build_payload(bad, None, "editorial-desk")

    def test_vfm07_parse_retry_after_numeric_http_date_and_fallback(self) -> None:
        hdrs = email.message.Message()
        hdrs["Retry-After"] = "15"
        self.assertAlmostEqual(mod.parse_retry_after(hdrs), 15.0)

        hdrs_date = email.message.Message()
        hdrs_date["Retry-After"] = "Mon, 07 Dec 2026 15:05:30 GMT"
        now_ts = email.utils.parsedate_to_datetime("Mon, 07 Dec 2026 15:05:00 GMT").timestamp()
        self.assertAlmostEqual(mod.parse_retry_after(hdrs_date, now=now_ts), 30.0)

        hdrs_bad = email.message.Message()
        hdrs_bad["Retry-After"] = "not-a-valid-header"
        self.assertAlmostEqual(mod.parse_retry_after(hdrs_bad, default_wait=42.0), 42.0)
        self.assertAlmostEqual(mod.parse_retry_after(None, default_wait=12.0), 12.0)

    def test_vfm07_post_correction_retries_http_429_with_retry_after(self) -> None:
        hdrs = email.message.Message()
        hdrs["Retry-After"] = "3"
        err_429 = urllib.error.HTTPError(
            "https://aiwatchdogs.in/api/admin/findings/fnd-1/correction",
            429,
            "Too Many Requests",
            hdrs,
            io.BytesIO(b'{"error":"rate_limited"}'),
        )

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self) -> bytes:
                return b'{"correction_id":"cor-ok","already_applied":false}'

        buf_err = io.StringIO()
        with (
            mock.patch.object(mod._NO_REDIRECT_OPENER, "open", side_effect=[err_429, _FakeResp()]) as mocked_open,
            mock.patch.object(mod.time, "sleep") as mocked_sleep,
            redirect_stderr(buf_err),
        ):
            res = mod.post_correction(
                "https://aiwatchdogs.in",
                "x" * 24,
                "fnd-1",
                {"summary": "test"},
                max_429_retries=2,
                max_429_wait=10.0,
            )
        self.assertEqual(res["correction_id"], "cor-ok")
        self.assertEqual(mocked_open.call_count, 2)
        mocked_sleep.assert_called_once_with(3.0)
        self.assertIn("HTTP 429 received", buf_err.getvalue())

    def test_vfm07_http_429_aborts_when_wait_exceeds_bound_or_retries_exhausted(self) -> None:
        hdrs_huge = email.message.Message()
        hdrs_huge["Retry-After"] = "9999"
        err_huge = urllib.error.HTTPError(
            "https://aiwatchdogs.in/api/admin/findings/fnd-1/correction",
            429,
            "Too Many Requests",
            hdrs_huge,
            io.BytesIO(b"rate limited"),
        )
        with (
            mock.patch.object(mod._NO_REDIRECT_OPENER, "open", side_effect=err_huge),
            mock.patch.object(mod.time, "sleep") as mocked_sleep,
        ):
            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    mod.post_correction(
                        "https://aiwatchdogs.in",
                        "x" * 24,
                        "fnd-1",
                        {"summary": "test"},
                        max_429_retries=2,
                        max_429_wait=30.0,
                    )
                self.assertEqual(ctx.exception.code, 429)
                mocked_sleep.assert_not_called()
            finally:
                err_huge.close()

        hdrs_short = email.message.Message()
        hdrs_short["Retry-After"] = "1"
        errs = [
            urllib.error.HTTPError(
                "https://aiwatchdogs.in/api/admin/findings/fnd-1/correction",
                429,
                "Too Many Requests",
                hdrs_short,
                io.BytesIO(b"still limited"),
            )
            for _ in range(2)
        ]
        with (
            mock.patch.object(mod._NO_REDIRECT_OPENER, "open", side_effect=errs),
            mock.patch.object(mod.time, "sleep") as mocked_sleep2,
            redirect_stderr(io.StringIO()),
        ):
            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    mod.post_correction(
                        "https://aiwatchdogs.in",
                        "x" * 24,
                        "fnd-1",
                        {"summary": "test"},
                        max_429_retries=1,
                        max_429_wait=30.0,
                    )
                self.assertEqual(ctx2.exception.code, 429)
                mocked_sleep2.assert_called_once_with(1.0)
            finally:
                for e in errs:
                    e.close()

    def test_vfm07_delay_seconds_pacing_and_cli_validation(self) -> None:
        buf_err = io.StringIO()
        with redirect_stderr(buf_err):
            rc_neg = mod.main(["--delay-seconds", "-1"])
        self.assertEqual(rc_neg, 2)
        self.assertIn("--delay-seconds", buf_err.getvalue())

        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            first_two = [r["finding_id"] for r in list(csv.DictReader(fh))[:2]]

        env = {
            "AIWATCHDOGS_ALLOW_DESTRUCTIVE": "1",
            "AIWATCHDOGS_ADMIN_SECRET": "x" * 24,
        }
        buf_out = io.StringIO()
        with (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(mod, "already_corrected", return_value=False),
            mock.patch.object(mod, "post_correction", return_value={"correction_id": "cor-1", "already_applied": False}) as mocked_post,
            mock.patch.object(mod.time, "sleep") as mocked_sleep,
            redirect_stdout(buf_out),
        ):
            rc = mod.main([
                "--apply",
                "--i-understand",
                "--delay-seconds",
                "0.5",
                "--finding-id",
                first_two[0],
                "--finding-id",
                first_two[1],
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(mocked_post.call_count, 2)
        mocked_sleep.assert_called_once_with(0.5)

    def test_vfl02_missing_companion_files_or_rows_fail_fast(self) -> None:
        missing = HERE / "__does_not_exist__.jsonl"
        with self.assertRaises(FileNotFoundError):
            mod.load_manifest_evidence(missing)
        with self.assertRaises(FileNotFoundError):
            mod.load_manifest_v2_metrics(missing)
        with self.assertRaises(FileNotFoundError):
            mod.load_published_titles(missing)

        buf_err = io.StringIO()
        with (
            mock.patch.object(mod, "load_manifest_evidence", side_effect=FileNotFoundError("missing manifest.jsonl")),
            redirect_stderr(buf_err),
        ):
            rc_file = mod.main([])
        self.assertEqual(rc_file, 2)
        self.assertIn("missing manifest.jsonl", buf_err.getvalue())

        buf_err2 = io.StringIO()
        with (
            mock.patch.object(mod, "load_manifest_evidence", return_value={}),
            redirect_stderr(buf_err2),
        ):
            rc_ev = mod.main(["--finding-id", "fnd-98d6040d5493"])
        self.assertEqual(rc_ev, 2)
        self.assertIn("missing evidence URLs", buf_err2.getvalue())

        buf_err3 = io.StringIO()
        with (
            mock.patch.object(mod, "load_manifest_v2_metrics", return_value={}),
            redirect_stderr(buf_err3),
        ):
            rc_metrics = mod.main(["--finding-id", "fnd-98d6040d5493"])
        self.assertEqual(rc_metrics, 2)
        self.assertIn("missing v2.metrics", buf_err3.getvalue())

        buf_err4 = io.StringIO()
        with (
            mock.patch.object(mod, "load_published_titles", return_value={}),
            redirect_stderr(buf_err4),
        ):
            rc_title = mod.main(["--finding-id", "fnd-98d6040d5493"])
        self.assertEqual(rc_title, 2)
        self.assertIn("missing original title", buf_err4.getvalue())

    def test_vfl07_latest_correction_only_and_bool_exposure_rejected(self) -> None:
        evidence = mod.load_manifest_evidence(HERE / "manifest.jsonl")
        titles = mod.load_published_titles(HERE / "published.jsonl")
        v2_metrics_map = mod.load_manifest_v2_metrics(HERE / "manifest.jsonl")
        with (HERE / "financial_changes.csv").open("r", encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        ganga = next(r for r in rows if r["finding_id"] == "fnd-98d6040d5493")
        urls = evidence["fnd-98d6040d5493"]
        self.assertGreaterEqual(len(urls), 2)
        payload = mod.build_payload(
            ganga,
            urls,
            "editorial-desk",
            titles["fnd-98d6040d5493"],
            v2_metrics=v2_metrics_map["fnd-98d6040d5493"],
        )

        # Latest matching correction (index 0, DESC order) lacks secondary URL while older index 1 had it -> MUST NOT skip!
        reverted_latest = {
            "id": "fnd-98d6040d5493",
            "status": "corrected",
            "title": payload["updated_title"],
            "summary": payload["updated_summary"],
            "monetary_exposure_inr": payload["updated_monetary_exposure_inr"],
            "anomaly_metrics": dict(payload["updated_anomaly_metrics"]),  # type: ignore[arg-type]
            "rti_draft": {"status": "draft"},
            "corrections": [
                {"summary": payload["summary"], "source_evidence_url": urls[0]},
                {"summary": payload["summary"], "source_evidence_url": urls[0], "secondary_evidence_url": urls[1], "evidence_urls": urls},
            ],
        }
        self.assertFalse(mod.finding_matches_payload(reverted_latest, payload))

        # Flip order so latest matching correction (index 0) has all URLs -> converged!
        reverted_latest["corrections"].reverse()  # type: ignore[union-attr]
        self.assertTrue(mod.finding_matches_payload(reverted_latest, payload))

        # Boolean monetary_exposure_inr must NEVER pass numeric exposure comparison (isinstance(True, int) is True!)
        bool_payload = dict(payload)
        bool_payload["updated_monetary_exposure_inr"] = 1.0
        bool_finding = dict(reverted_latest)
        bool_finding["monetary_exposure_inr"] = True
        self.assertFalse(mod.finding_matches_payload(bool_finding, bool_payload))


if __name__ == "__main__":
    unittest.main()
