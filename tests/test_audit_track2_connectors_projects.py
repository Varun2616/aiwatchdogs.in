"""Regression tests for Track 2 audit findings across loader.py, kerala.py, and projects.py."""

from __future__ import annotations

import copy
import gzip
import io
import json
import os
import socket
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest

from aiwatchdogs.connectors import kerala, loader
from aiwatchdogs.core.safety import compute_sha256, verhoeff_generate_check_digit
from aiwatchdogs.hub.database import Database
from aiwatchdogs.projects import (
    _validation_code_digest,
    is_unsafe_regex,
    list_active_project_headers,
    load_project_files,
    sync_projects,
    validate_project,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
COMMIT_40 = "0123456789abcdef0123456789abcdef01234567"
VALID_AADHAAR = "23456789012" + verhoeff_generate_check_digit("23456789012")
VALID_AADHAAR_INT = int(VALID_AADHAAR)


def _make_project(slug: str = "test-audit-proj", **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "slug": slug,
        "title": f"Audit project for {slug}",
        "summary": "Checks published public budget figures against official expenditure statements.",
        "posted_by": {"name": "Civic Watch", "handle": "@civicwatch", "url": "https://example.org"},
        "pillar": "budget",
        "status": "active",
        "jurisdiction": "State:Test",
        "authority": "Finance Department, Government of Test",
        "scope": ["Published budget lines"],
        "out_of_scope": ["Private individuals"],
        "statutory_anchors": [],
        "sources": [
            {"name": "State Budget Portal", "publisher": "Finance Dept", "url": "https://finance.test.gov.in"}
        ],
        "methodology_code": "M5",
        "tasks": [
            {
                "id": f"{slug}-t1",
                "title": "Verify FY 2024-25 head",
                "instructions": "Fetch pinned file, verify SHA-256, run deterministic check.",
                "dataset_key": f"{slug}-k1",
                "estimated_tokens": 100_000,
                "estimate_basis": "2 turns at 50,000 tokens",
                "financial_quantity_type": "budget_and_treasury_expenditure",
                "payload": {
                    "retrieval_url": f"https://raw.githubusercontent.com/org/repo/{COMMIT_40}/data/budget.csv",
                    "expected_sha256": SHA_A,
                    "official_publisher": "Finance Department, Government of Test",
                    "source_landing_page": "https://finance.test.gov.in",
                },
            }
        ],
    }
    base.update(overrides)
    return base


def _make_xlsx_bytes(
    sheets: list[tuple[str, str]],
    *,
    rel_target_prefix: str = "worksheets/",
    shared_strings: list[str] | None = None,
) -> bytes:
    """Build a minimal valid OOXML .xlsx workbook in memory."""
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            "</Types>",
        )
        sheet_xml_entries = []
        rel_entries = []
        for idx, (sname, xml_body) in enumerate(sheets, start=1):
            rid = f"rId{idx}"
            sheet_xml_entries.append(f'<sheet name="{sname}" sheetId="{idx}" r:id="{rid}"/>')
            rel_entries.append(
                f'<Relationship Id="{rid}" '
                'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                f'Target="{rel_target_prefix}sheet{idx}.xml"/>'
            )
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", xml_body)
        zf.writestr(
            "xl/workbook.xml",
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<workbook xmlns="{ns}" xmlns:r="{rel_ns}"><sheets>{"".join(sheet_xml_entries)}</sheets></workbook>',
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'{"".join(rel_entries)}'
            "</Relationships>",
        )
        if shared_strings is not None:
            si_xml = "".join(f"<si><t>{s}</t></si>" for s in shared_strings)
            zf.writestr(
                "xl/sharedStrings.xml",
                f'<?xml version="1.0" encoding="UTF-8"?><sst xmlns="{ns}">{si_xml}</sst>',
            )
    return buf.getvalue()


def _mock_remote_fetch(
    monkeypatch: pytest.MonkeyPatch,
    body: bytes,
    *,
    content_type: str = "text/csv",
    url: str = "https://portal.gov.in/data.csv",
    final_url: str | None = None,
) -> list[dict[str, Any]]:
    """Patch httpx.Client.stream to serve ``body`` without network access."""
    calls: list[dict[str, Any]] = []

    class _FakeResp:
        def __init__(self, req_url: str) -> None:
            self.status_code = 200
            self.headers = {"content-type": content_type, "content-length": str(len(body))}
            self.url = final_url or req_url

        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def raise_for_status(self) -> None:
            return None

        def iter_bytes(self):
            yield body

    def fake_stream(self: Any, method: str, req_url: Any, **kwargs: Any) -> _FakeResp:
        calls.append({"method": method, "url": str(req_url), "headers": dict(self.headers), "kwargs": kwargs})
        return _FakeResp(str(req_url))

    monkeypatch.setattr(httpx.Client, "stream", fake_stream)
    return calls


# =============================================================================
# A. loader.py — R4-CRIT-02: PII scrubbing & cache persistence guards
# =============================================================================


def test_r4_crit_02_fast_scrub_handles_int_float_set_and_sensitive_lists() -> None:
    records = [
        {
            "contact": 9876543210,
            "uid": VALID_AADHAAR_INT,
            "phone": [9876543210.0],
            "phones": {9876543210},
            "bank_account": [123456789012],
            "amount_inr": 9876543210,  # legitimate financial amount must NOT be scrubbed
        }
    ]
    scrubbed, tags = loader._fast_scrub_records(records)
    rec = scrubbed[0]
    assert rec["contact"] == "[REDACTED_PHONE]"
    assert rec["uid"] == "[REDACTED_AADHAAR]"
    assert rec["phone"] == ["[REDACTED_PHONE]"]
    assert rec["phones"] == {"[REDACTED_PHONE]"}
    assert rec["bank_account"] == ["[REDACTED_BANK_ACCOUNT]"]
    assert rec["amount_inr"] == 9876543210
    assert {"phone", "aadhaar", "bank_account"} <= set(tags)


def test_r4_crit_02_pii_in_filtered_out_rows_blocks_disk_and_mem_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_CACHE", raising=False)
    csv_body = (
        b"buyer_name,amount_inr,notes\n"
        b"Dept Clean,100000,Routine tender\n"
        b"Dept Other,200000,Call officer at 9876543210\n"
    )
    digest = compute_sha256(csv_body)
    url = "https://portal.gov.in/filtered-pii.csv"
    _mock_remote_fetch(monkeypatch, csv_body, content_type="text/csv", url=url)

    try:
        ds = loader.load_dataset(
            url,
            context={"max_rows": 1},
            expected_sha256=digest,
            use_cache=True,
        )
        assert len(ds.records) == 1
        assert "phone" in ds.pii_redactions
        url_hash = compute_sha256(url)
        assert not (tmp_path / "cache" / f"{url_hash}.bin").exists()
        assert not (tmp_path / "cache" / f"{url_hash}.meta.json").exists()
        assert loader._read_pinned_mem_cache(url, digest, 10_000_000) is None
    finally:
        loader._evict_pinned_mem_cache(url)


def test_r4_crit_02_pii_on_cache_hit_purges_disk_and_mem_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_CACHE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    csv_body = b"buyer_name,notes\nDept A,Clean\nDept B,Contact rahul.sharma@gmail.com\n"
    digest = compute_sha256(csv_body)
    url = "https://portal.gov.in/preseeded-pii.csv"
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

    # Simulate pre-existing disk + memory cache entry containing PII
    loader._persist_raw_cache_if_clean(url, csv_body, "text/csv", digest, now, has_pii=False)
    loader._store_pinned_mem_cache(url, digest, csv_body, "text/csv", now, has_pii=False)
    url_hash = compute_sha256(url)
    assert (tmp_path / "cache" / f"{url_hash}.bin").exists()

    try:
        # Serve from cache hit with filter hiding row 2 -> MUST still detect PII and purge BOTH caches!
        ds = loader.load_dataset(
            url,
            context={"filter_buyer": "Dept A"},
            expected_sha256=digest,
            use_cache=True,
        )
        assert len(ds.records) == 1
        assert "email" in ds.pii_redactions
        assert not (tmp_path / "cache" / f"{url_hash}.bin").exists()
        assert not (tmp_path / "cache" / f"{url_hash}.meta.json").exists()
        assert loader._read_pinned_mem_cache(url, digest, 10_000_000) is None
    finally:
        loader._evict_pinned_mem_cache(url)


def test_r4_crit_02_multimember_zip_tar_multisheet_xlsx_html_json_meta_block_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_CACHE", raising=False)

    # 1. Multi-member ZIP: member 1 clean JSON, member 2 has email PII
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("clean.json", '[{"id": "T1", "amount": 500}]')
        zf.writestr("other.txt", "Officer personal email: leak@gmail.com")
    zip_bytes = zbuf.getvalue()

    # 2. Multi-member TAR: member 1 clean CSV, member 2 has Aadhaar PII
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w") as tf:
        for name, data in (
            ("clean.csv", b"id,val\n1,100\n"),
            ("extra.txt", f"Aadhaar: {VALID_AADHAAR}".encode()),
        ):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = tbuf.getvalue()

    # 3. Multi-sheet XLSX: Sheet1 clean, Sheet2 has bank_account PII
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    sheet1 = (
        f'<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>dept</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>Health</t></is></c></row>'
        "</sheetData></worksheet>"
    )
    sheet2 = (
        f'<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>bank_account</t></is></c></row>'
        '<row r="2"><c r="A2"><v>123456789012</v></c></row>'
        "</sheetData></worksheet>"
    )
    xlsx_bytes = _make_xlsx_bytes([("Summary", sheet1),("Details", sheet2)])

    # 4. Non-table HTML: table clean, paragraph outside table has email PII
    html_bytes = (
        b"<html><body>"
        b"<table><tr><th>Dept</th><th>Scheme</th><th>Budget</th></tr>"
        b"<tr><td>PWD</td><td>Roads</td><td>100</td></tr></table>"
        b"<p>Queries: personal.officer@gmail.com</p>"
        b"</body></html>"
    )

    # 5. Extra JSON metadata outside releases array
    json_meta_bytes = json.dumps(
        {
            "publisher": {"name": "State Dept", "contactEmail": "private.person@gmail.com"},
            "releases": [{"ocid": "ocds-1", "tender": {"id": "T1", "title": "Road Work"}}],
        }
    ).encode("utf-8")

    cases = [
        ("https://portal.gov.in/multi.zip", "application/zip", zip_bytes),
        ("https://portal.gov.in/multi.tar", "application/x-tar", tar_bytes),
        (
            "https://portal.gov.in/multi.xlsx",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            xlsx_bytes,
        ),
        ("https://portal.gov.in/page.html", "text/html", html_bytes),
        ("https://portal.gov.in/ocds-meta.json", "application/json", json_meta_bytes),
    ]
    for url, ct, raw in cases:
        digest = compute_sha256(raw)
        _mock_remote_fetch(monkeypatch, raw, content_type=ct, url=url)
        try:
            loader.load_dataset(url, expected_sha256=digest, use_cache=True)
            uh = compute_sha256(url)
            assert not (tmp_path / "cache" / f"{uh}.bin").exists(), f"Raw PII artifact cached for {url}"
            assert loader._read_pinned_mem_cache(url, digest, 10_000_000) is None, f"Mem cached PII for {url}"
        finally:
            loader._evict_pinned_mem_cache(url)


# =============================================================================
# A. loader.py — R2-L5: XML DTD/ENTITY & billion-laughs hardening
# =============================================================================


@pytest.mark.parametrize(
    "payload",
    [
        b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>',
        (
            b'<?xml version="1.0"?><!DOCTYPE lolz ['
            b'<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;">'
            b"]><lolz>&lol2;</lolz>"
        ),
        '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE foo><root/>'.encode("utf-16"),
    ],
)
def test_r2_l5_xml_doctype_entity_and_billion_laughs_rejected(payload: bytes) -> None:
    with pytest.raises(ValueError, match="DTD/ENTITY"):
        loader._safe_xml_fromstring(payload, "test.xml")
    with pytest.raises(ValueError, match="DTD/ENTITY"):
        list(loader._safe_xml_iterparse(payload, "test.xml"))


# =============================================================================
# A. loader.py — R3-003, R3-006, R3-007: OCDS parser contract
# =============================================================================


def test_r3_003_qualified_bid_count_requires_complete_bidder_statuses() -> None:
    # 2 bidders: one valid, one missing status -> MUST be None (never 1!)
    rel_partial = {
        "ocid": "ocds-r3-003-a",
        "tender": {"id": "T1", "numberOfTenderers": 2},
        "bids": {"details": [{"id": "B1", "status": "valid"}, {"id": "B2"}]},
    }
    row_partial = loader._flatten_ocds_release(rel_partial, {})
    assert row_partial["bid_count"] == 2
    assert row_partial["qualified_bid_count"] is None

    # Incomplete bids.details (numberOfTenderers=3, only 1 detail entry) -> None!
    rel_incomplete = {
        "ocid": "ocds-r3-003-b",
        "tender": {"id": "T2", "numberOfTenderers": 3},
        "bids": {"details": [{"id": "B1", "status": "valid"}]},
    }
    assert loader._flatten_ocds_release(rel_incomplete, {})["qualified_bid_count"] is None

    # Every recorded bidder has a known status -> derived accurately!
    rel_complete = {
        "ocid": "ocds-r3-003-c",
        "tender": {"id": "T3", "numberOfTenderers": 2},
        "bids": {
            "details": [
                {"id": "B1", "status": "valid"},
                {"id": "B2", "status": "Rejected-Technical"},
            ]
        },
    }
    assert loader._flatten_ocds_release(rel_complete, {})["qualified_bid_count"] == 1

    # Explicit authoritative numberOfQualifiedTenderers=0 is preserved (not ignored as falsy)
    rel_explicit_zero = {
        "ocid": "ocds-r3-003-d",
        "tender": {"id": "T4", "numberOfTenderers": 2, "numberOfQualifiedTenderers": 0},
    }
    assert loader._flatten_ocds_release(rel_explicit_zero, {})["qualified_bid_count"] == 0


def test_r3_006_ocds_multi_award_multi_supplier_preserved_as_one_record() -> None:
    pkg = {
        "releases": [
            {
                "ocid": "ocds-multi-1",
                "tender": {"id": "TM-1", "title": "District Road Works", "value": {"amount": 500000, "currency": "INR"}},
                "awards": [
                    {
                        "id": "AW-1",
                        "date": "2024-06-01",
                        "value": {"amount": 100000, "currency": "INR"},
                        "suppliers": [
                            {"id": "S1", "name": "Alpha Infra"},
                            {"id": "S2", "name": "Beta Roads"},
                        ],
                    },
                    {
                        "id": "AW-2",
                        "date": "2024-06-05",
                        "value": {"amount": 250000, "currency": "INR"},
                        "suppliers": [{"id": "S3", "name": "Gamma Civil"}],
                    },
                ],
            }
        ]
    }
    recs, _, _, fmt = loader._parse_json_bytes(json.dumps(pkg).encode("utf-8"), "https://assam.open-contracting.in/a.json")
    assert fmt == "ocds_json"
    assert len(recs) == 1  # one record per tender!
    rec = recs[0]
    assert rec["award_count"] == 2
    assert len(rec["awards"]) == 2
    assert rec["awards"][0]["id"] == "AW-1"
    assert rec["awards"][1]["id"] == "AW-2"
    assert rec["total_award_value_inr"] == 350000.0
    assert rec["award_value_inr"] == 100000.0  # backward-compatible first award
    assert rec["winner_name"] == "Alpha Infra"
    assert rec["vendor_name"] == "Alpha Infra"
    assert rec["all_suppliers"] == ["Alpha Infra", "Beta Roads", "Gamma Civil"]
    assert [s["id"] for s in rec["suppliers"]] == ["S1", "S2", "S3"]


def test_r3_007_ocds_non_inr_currency_never_assigned_to_inr_fields() -> None:
    rel_fx = {
        "ocid": "ocds-fx-1",
        "tender": {"id": "TFX-1", "value": {"amount": 10000, "currency": "USD"}},
        "awards": [
            {
                "id": "AFX-1",
                "value": {"amount": 9500, "currency": "EUR"},
                "suppliers": [{"id": "SF1", "name": "Euro Supply GmbH"}],
            }
        ],
    }
    rec = loader._flatten_ocds_release(rel_fx, {})
    assert rec["estimate_currency"] == "USD"
    assert rec["award_currency"] == "EUR"
    assert rec["currency"] == "EUR"
    assert rec["tender_estimate_inr"] is None
    assert rec["tender_value_inr"] is None
    assert rec["tender_estimate_original"] == 10000.0
    assert rec["award_value_inr"] is None
    assert rec["award_amount_inr"] is None
    assert rec["total_award_value_inr"] is None
    assert rec["award_value_original"] == 9500.0
    assert rec["has_award"] is True

    # Flat OCDS CSV row also respects non-INR currency
    flat = loader._normalize_ocds_flat_row(
        {
            "ocid": "ocds-fx-flat",
            "tender/id": "TF-2",
            "tender/value/amount": "5000",
            "tender/value/currency": "USD",
            "awards/0/value/amount": "4800",
            "awards/0/value/currency": "USD",
            "awards/0/suppliers/0/name": "Global Vendor",
        },
        "https://portal.gov.in/flat.csv",
    )
    assert flat["tender_estimate_inr"] is None
    assert flat["award_value_inr"] is None
    assert flat["tender_estimate_original"] == 5000.0
    assert flat["award_value_original"] == 4800.0
    assert flat["estimate_currency"] == "USD"
    assert flat["award_currency"] == "USD"


# =============================================================================
# A. loader.py — R4-HIGH-25: Accept-Encoding, Slow-Loris, nested decompression, FD leak
# =============================================================================


def test_r4_high_25_accept_encoding_identity_and_slow_loris_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _mock_remote_fetch(monkeypatch, b"a,b\n1,2\n", url="https://portal.gov.in/ok.csv")
    loader._fetch_remote_bytes("https://portal.gov.in/ok.csv")
    lowered_hdrs = {k.lower(): v for k, v in calls[0]["headers"].items()}
    assert lowered_hdrs.get("accept-encoding") == "identity"

    # Simulate Slow-Loris drip: monotonic clock advances past total_timeout mid-stream
    clock = [100.0]

    def fake_monotonic() -> float:
        return clock[0]

    class _SlowResp:
        status_code = 200
        headers = {"content-type": "text/csv"}
        url = "https://portal.gov.in/slow.csv"

        def __enter__(self) -> "_SlowResp":
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def raise_for_status(self) -> None:
            return None

        def iter_bytes(self):
            yield b"a,b\n"
            clock[0] += 10.0  # exceeds total_timeout=2.0s
            yield b"1,2\n"

    monkeypatch.setattr(loader.time, "monotonic", fake_monotonic)
    monkeypatch.setattr(httpx.Client, "stream", lambda *_a, **_kw: _SlowResp())
    with pytest.raises(TimeoutError, match="wall-clock deadline"):
        loader._fetch_remote_bytes("https://portal.gov.in/slow.csv", timeout=30.0, total_timeout=2.0)


def test_r4_high_25_nested_zip_gz_enforces_shared_decompression_budget(tmp_path: Path) -> None:
    # Build a 2-stage .zip.gz whose cumulative decompressed size exceeds the shared budget
    # even though stage 1 alone is tiny!
    inner_text = ("a,b\n" + ("1,2\n" * 60_000)).encode("utf-8")  # ~240 KiB
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("data.csv", inner_text)
    zip_bytes = zbuf.getvalue()
    zip_gz_bytes = gzip.compress(zip_bytes)
    assert len(zip_gz_bytes) < 2000  # >120x cumulative ratio!

    target = tmp_path / "bomb.zip.gz"
    target.write_bytes(zip_gz_bytes)
    with pytest.raises(ValueError, match="compression ratio|maximum allowed"):
        loader.load_dataset(
            str(target),
            allow_local_files=True,
            context={"max_compression_ratio": 50.0},
        )


def test_r4_high_25_atomic_write_closes_fd_on_fchmod_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed_fds: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)

    def boom_fchmod(_fd: int, _mode: int) -> None:
        raise OSError("fchmod denied")

    monkeypatch.setattr(os, "fchmod", boom_fchmod)
    monkeypatch.setattr(os, "close", track_close)

    with pytest.raises(OSError, match="fchmod denied"):
        loader._atomic_write_private(tmp_path / "out.bin", b"hello", prefix="test_", cdir=tmp_path)
    assert len(closed_fds) == 1
    assert list(tmp_path.iterdir()) == []


# =============================================================================
# A. loader.py — R4-HIGH-27: Extensionless staged files & OCDS jurisdiction
# =============================================================================


def test_r4_high_27_extensionless_staged_files_and_ocds_jurisdiction(tmp_path: Path) -> None:
    # 1. CSV staged at $CSC_INPUTS_DIR/primary-source (no extension!)
    csv_staged = tmp_path / "primary-source"
    csv_staged.write_bytes(b"dept,scheme,amount\nHealth,Clinic,50000\n")
    assert loader._infer_format(str(csv_staged), None, "", csv_staged.read_bytes()) == "csv"
    ds_csv = loader.load_dataset(str(csv_staged), allow_local_files=True)
    assert ds_csv.format == "csv"
    assert len(ds_csv.records) == 1
    assert ds_csv.records[0]["dept"] == "Health"

    # 2. XLSX staged without extension is classified as xlsx (NOT zip)
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    sheet_xml = (
        f'<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>'
        '<row r="1"><c r="A1" t="inlineStr"><is><t>col1</t></is></c></row>'
        '<row r="2"><c r="A2" t="inlineStr"><is><t>val1</t></is></c></row>'
        "</sheetData></worksheet>"
    )
    xlsx_bytes = _make_xlsx_bytes([("Sheet1", sheet_xml)])
    assert loader._infer_format(str(tmp_path / "primary-source"), None, "", xlsx_bytes) == "xlsx"

    # 3. XML, HTML, PDF sniffing without extension
    assert loader._infer_format("primary-source", None, "", b"%PDF-1.7\n...") == "pdf"
    assert loader._infer_format("primary-source", None, "", b'<?xml version="1.0"?><root/>') == "xml"
    assert loader._infer_format("primary-source", None, "", b"<!DOCTYPE html><html></html>") == "html"

    # 4. OCDS JSON staged at extensionless primary-source preserves state jurisdiction from canonical source_url
    ocds_staged = tmp_path / "primary-source-ocds"
    ocds_payload = {"releases": [{"ocid": "ocds-assam-1", "tender": {"id": "T1", "title": "Bridge"}}]}
    ocds_staged.write_text(json.dumps(ocds_payload), encoding="utf-8")
    ds_ocds = loader.load_dataset(
        str(ocds_staged),
        allow_local_files=True,
        context={
            "source_url": f"https://raw.githubusercontent.com/CivicDataLab/assam-tenders-data/{COMMIT_40}/tenders.json"
        },
    )
    assert ds_ocds.format == "ocds_json"
    assert ds_ocds.records[0]["jurisdiction"] == "State:Assam"


# =============================================================================
# A. loader.py — R4-MED-18: Cache & format parsing fixes
# =============================================================================


def test_r4_med_18_cache_hit_revalidates_final_url(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_CACHE", raising=False)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )
    body = b"k,v\n1,2\n"
    digest = compute_sha256(body)
    orig_url = "https://portal.gov.in/start.csv"
    redir_url = "https://other.example.org/final.csv"
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    loader._persist_raw_cache_if_clean(orig_url, body, "text/csv", digest, now, has_pii=False, final_url=redir_url)

    seen_urls: list[str] = []

    def strict_validator(u: str) -> None:
        seen_urls.append(u)
        if "other.example.org" in u:
            raise PermissionError("blocked redirect host")

    with pytest.raises(PermissionError, match="blocked redirect host"):
        loader._fetch_remote_bytes(
            orig_url,
            use_cache=True,
            expected_sha256=digest,
            url_validator=strict_validator,
            return_final_url=True,
        )
    assert redir_url in seen_urls


def test_r4_med_18_smaller_max_download_bytes_preserves_valid_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("AIWATCHDOGS_DISABLE_CACHE", raising=False)
    body = b"a,b\n" + (b"1,2\n" * 100)
    digest = compute_sha256(body)
    url = "https://portal.gov.in/shared-cache.csv"
    now = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    loader._persist_raw_cache_if_clean(url, body, "text/csv", digest, now, has_pii=False)
    loader._store_pinned_mem_cache(url, digest, body, "text/csv", now, has_pii=False)

    try:
        with pytest.raises(ValueError, match="exceeds limit"):
            loader._read_validated_cache(url, digest, max_download_bytes=50)
        with pytest.raises(ValueError, match="exceeds limit"):
            loader._read_pinned_mem_cache(url, digest, max_download_bytes=50)

        # Valid shared cache files & mem cache MUST still be intact!
        url_hash = compute_sha256(url)
        assert (tmp_path / "cache" / f"{url_hash}.bin").exists()
        hit = loader._read_validated_cache(url, digest, max_download_bytes=10_000)
        assert hit is not None and hit[0] == body
        mhit = loader._read_pinned_mem_cache(url, digest, max_download_bytes=10_000)
        assert mhit is not None and mhit[0] == body
    finally:
        loader._evict_pinned_mem_cache(url)


def test_r4_med_18_csv_hash_headers_multiline_headers_xlsx_and_soft_404() -> None:
    # 1. Real CSV headers starting with '#' are preserved
    recs1, _ = loader._parse_csv_bytes(b"#,Name,Amount\n1,Alpha,100\n", "test.csv")
    assert len(recs1) == 1 and recs1[0]["#"] == "1" and recs1[0]["Name"] == "Alpha"

    recs2, _ = loader._parse_csv_bytes(b"#ID,Name,Amount\n42,Beta,200\n", "test.csv")
    assert len(recs2) == 1 and recs2[0]["#ID"] == "42"

    # Real metadata comment line is still skipped
    recs3, _ = loader._parse_csv_bytes(b"# Exported by NIC portal\nID,Name,Amount\n7,Gamma,300\n", "test.csv")
    assert len(recs3) == 1 and recs3[0]["ID"] == "7"

    # Multiline quoted header works cleanly
    recs4, _ = loader._parse_csv_bytes(b'"Sl.\nNo.",Name,Amount\n1,Delta,400\n', "test.csv")
    assert len(recs4) == 1 and recs4[0]["Name"] == "Delta" and recs4[0]["Amount"] == "400"

    # 2. XLSX with cells missing 'r' attribute AND relative '../xl/worksheets/' target
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    no_r_sheet = (
        f'<?xml version="1.0"?><worksheet xmlns="{ns}"><sheetData>'
        '<row><c t="inlineStr"><is><t>Dept</t></is></c><c t="inlineStr"><is><t>Spend</t></is></c></row>'
        '<row><c t="inlineStr"><is><t>Education</t></is></c><c><v>750</v></c></row>'
        "</sheetData></worksheet>"
    )
    xlsx_bytes = _make_xlsx_bytes([("Data", no_r_sheet)], rel_target_prefix="../xl/worksheets/")
    xrecs, _, xfmt, _ = loader._parse_xlsx_bytes(xlsx_bytes, "test.xlsx")
    assert xfmt == "xlsx"
    assert len(xrecs) == 1 and xrecs[0]["Dept"] == "Education" and xrecs[0]["Spend"] == "750"

    # 3. Content-Type: text/html soft-404 NOT overridden by .csv/.json URL extension
    soft_404 = b"<!DOCTYPE html><html><head><title>404</title></head><body>Not found</body></html>"
    assert loader._infer_format("https://portal.gov.in/report.csv", None, "text/html; charset=utf-8", soft_404) == "html"
    assert loader._infer_format("https://portal.gov.in/data.json", None, "text/html", soft_404) == "html"


def test_r4_med_18_access_denied_prose_allowed_but_waf_interstitial_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Legitimate court/RTI public record HTML discussing "access denied" in body text
    rti_html = (
        b"<!DOCTYPE html><html><head><title>CIC Order Appeal 1234/2025</title></head><body>"
        b"<h1>Central Information Commission Order</h1>"
        b"<p>The appellant challenged the CPIO order in which access denied under Section 8(1)(j) "
        b"was cited without speaking reasons. " + (b"Public accountability context. " * 200) + b"</p>"
        b"</body></html>"
    )
    _mock_remote_fetch(monkeypatch, rti_html, content_type="text/html", url="https://cic.gov.in/order.html")
    raw, _, _, _ = loader._fetch_remote_bytes("https://cic.gov.in/order.html")
    assert b"Central Information Commission Order" in raw

    # Short WAF Access Denied block page MUST still raise PermissionError
    waf_html = (
        b"<!DOCTYPE html><html><head><title>Access Denied</title></head><body>"
        b"<h1>Access Denied</h1><p>You don't have permission to access this server. Reference #18.abc</p>"
        b"</body></html>"
    )
    _mock_remote_fetch(monkeypatch, waf_html, content_type="text/html", url="https://portal.gov.in/blocked.html")
    with pytest.raises(PermissionError, match="access denied"):
        loader._fetch_remote_bytes("https://portal.gov.in/blocked.html")


# =============================================================================
# B. kerala.py — R4-HIGH-26: SSRF/DNS, trust_env, robots, charset, parser, FY
# =============================================================================


def test_r4_high_26_kerala_dns_rebinding_and_trust_env_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # DNS resolving www.finance.kerala.gov.in to loopback MUST fail closed
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
    )
    client = httpx.Client(
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, text="<html></html>"))
    )
    try:
        with pytest.raises(PermissionError, match="non-public IP"):
            kerala.fetch_kerala_budget_documents(client=client)
    finally:
        client.close()

    # Live httpx.Client created by fetch_kerala_budget_documents MUST pass trust_env=False
    captured_kwargs: dict[str, Any] = {}
    real_client_cls = httpx.Client

    def spy_client(*args: Any, **kwargs: Any) -> httpx.Client:
        captured_kwargs.update(kwargs)
        raise RuntimeError("stop-before-network")

    monkeypatch.setattr(kerala.httpx, "Client", spy_client)
    with pytest.raises(RuntimeError, match="stop-before-network"):
        kerala.fetch_kerala_budget_documents()
    assert captured_kwargs.get("trust_env") is False
    assert captured_kwargs.get("follow_redirects") is False
    assert captured_kwargs.get("headers", {}).get("Accept-Encoding") == "identity"
    monkeypatch.setattr(kerala.httpx, "Client", real_client_cls)


def test_r4_high_26_kerala_robots_and_bogus_charset_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    # 1. robots.txt disallowing /bdgtDcs.jsp fails closed
    def disallow_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nDisallow: /bdgtDcs.jsp\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<html></html>")

    client = httpx.Client(transport=httpx.MockTransport(disallow_handler))
    try:
        with pytest.raises(PermissionError, match="robots.txt"):
            kerala.fetch_kerala_budget_documents(client=client, respect_robots=True, min_request_interval=0.0)
    finally:
        client.close()

    # 2. Bogus charset header does NOT raise LookupError; falls back cleanly to UTF-8
    def bogus_charset_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=bogus-charset-999"},
            content=b'<table><tr><td onclick="dwldDoc(\'abc12345\')">Budget 2025-26</td><td>19-06-2025</td><td>2025-26</td></tr></table>',
        )

    client2 = httpx.Client(transport=httpx.MockTransport(bogus_charset_handler))
    try:
        docs = kerala.fetch_kerala_budget_documents(client=client2, respect_robots=True, min_request_interval=0.0)
        assert len(docs) == 1
        assert docs[0].doc_id == "abc12345"
        assert docs[0].fiscal_year == "2025-26"
    finally:
        client2.close()


def test_r4_high_26_kerala_parser_unclosed_tags_inline_words_and_iso_date_fy() -> None:
    # Unclosed <tr> and <td>, inline tags splitting words, and ISO date in title (must NOT parse as FY!)
    html = """
    <table>
      <tr>
        <td onclick="dwldDoc('doc00001')"><b>Rev</b>ised <span>Bud</span>get Order dated 2024-05-15
        <td>15-05-2024
        <td>Order 2011-12-05
      <tr>
        <td onclick="dwldDoc('doc00002')">Annual Financial Statement 2024-05-15 for 2024-25
        <td>15-05-2024
    """
    docs = kerala.parse_kerala_budget_documents(html)
    assert len(docs) == 2
    assert docs[0].doc_id == "doc00001"
    assert docs[0].title == "Revised Budget Order dated 2024-05-15"
    assert docs[0].fiscal_year is None  # 2024-05-15 and 2011-12-05 are ISO dates, NOT fiscal years!
    assert docs[1].doc_id == "doc00002"
    assert docs[1].fiscal_year == "2024-25"  # skips ISO date 2024-05-15 and finds real FY 2024-25


# =============================================================================
# C. projects.py — Validation, ReDoS, BNS, Path/GitHub, and Sync fixes
# =============================================================================


def test_r4_crit_03_forbidden_and_unpinned_context_urls_rejected_across_methodologies() -> None:
    for forbidden_key, val in (
        ("secondary_dataset_url", "https://evil.example/data.csv"),
        ("max_pdf_chars", 999_999_999),
        ("secondary_sha256", SHA_B),
        ("_archive_member", "secret.csv"),
        ("_extract_html_text", True),
    ):
        proj = _make_project()
        proj["tasks"][0]["payload"]["context"] = {forbidden_key: val}
        errs = validate_project(proj, filename_stem=proj["slug"])
        assert any(forbidden_key in e for e in errs), f"Expected {forbidden_key} to be rejected, got {errs}"

    # Unpinned context.secondary_url on NON-P9 methodology (M5) MUST be rejected!
    proj_unpinned = _make_project()
    proj_unpinned["tasks"][0]["payload"]["context"] = {
        "secondary_url": f"https://raw.githubusercontent.com/org/repo/{COMMIT_40}/data/sec.csv"
    }
    errs = validate_project(proj_unpinned, filename_stem=proj_unpinned["slug"])
    assert any("secondary_expected_sha256" in e for e in errs), errs

    # Mutable GitHub branch in context.secondary_url MUST be rejected!
    proj_branch = _make_project()
    proj_branch["tasks"][0]["payload"]["context"] = {
        "secondary_url": "https://raw.githubusercontent.com/org/repo/main/data/sec.csv",
        "secondary_expected_sha256": SHA_B,
    }
    errs_b = validate_project(proj_branch, filename_stem=proj_branch["slug"])
    assert any("40-character commit SHA" in e for e in errs_b), errs_b


def test_r2_l2_trailing_newline_rejected_in_manifest_identifiers() -> None:
    proj_tid = _make_project()
    proj_tid["tasks"][0]["id"] = "valid-task-1\n"
    assert any("tasks[0].id" in e for e in validate_project(proj_tid, filename_stem=proj_tid["slug"]))

    proj_sha = _make_project()
    proj_sha["tasks"][0]["payload"]["expected_sha256"] = SHA_A + "\n"
    assert any("expected_sha256" in e for e in validate_project(proj_sha, filename_stem=proj_sha["slug"]))

    proj_slug = _make_project(slug="good-slug\n")
    assert any("'slug'" in e for e in validate_project(proj_slug, filename_stem="good-slug\n"))

    proj_code = _make_project(project_code="P1\n")
    assert any("project_code" in e for e in validate_project(proj_code, filename_stem=proj_code["slug"]))


def test_r4_high_24_redos_validator_catches_all_bypass_classes() -> None:
    for evil in (
        "a?" * 30 + "a" * 30,
        "(.)+(.)+(.)+(.)+X",
        r"[\s\S]+[\w\W]+[\d\D]+[\s\S]+!$",
        r"[a-z]+[a-z0-9]+[a-z0-9_]+!$",
        r"(?:.)+(?:.)+X",
    ):
        assert is_unsafe_regex(evil), f"Expected ReDoS pattern to be rejected: {evil!r}"

    for safe in (
        r"^\s*5\.\s*Delhi Police\s+\d",
        r"^1\.\s.*\.\.\s+\d+\s+\d+\s*$",
        r"^2055\s+\D+\s\d",
        r"^12,63,59,87\s+[\d,]+\s+[\d,]+\s+\(Voted\)\s+[\d,]+$",
    ):
        assert not is_unsafe_regex(safe), f"Legitimate pattern falsely rejected: {safe!r}"


def test_r4_high_23_and_r3_039_ub1_stage_upgrade_and_no_restore_on_priority_change(
    tmp_path: Path,
) -> None:
    db = Database(db_path=tmp_path / "ub1.db")
    pdir = tmp_path / "projects"
    pdir.mkdir()

    def _ub_task(tid: str, lines: list[dict[str, Any]], *, with_actuals: bool = False) -> dict[str, Any]:
        ub_ctx: dict[str, Any] = {
            "financial_year": "2024-25",
            "estimates_document": {
                "budget": "2025-26",
                "demand_no": 42,
                "url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe42.pdf",
                "sha256": SHA_A,
            },
            "lines": lines,
        }
        payload: dict[str, Any] = {
            "retrieval_url": "https://www.indiabudget.gov.in/budget2025-26/doc/eb/sbe42.pdf",
            "expected_sha256": SHA_A,
            "official_publisher": "Ministry of Finance",
            "source_landing_page": "https://www.indiabudget.gov.in",
            "context": {"union_budget": ub_ctx},
        }
        if with_actuals:
            ub_ctx["actuals_document"] = {
                "budget": "2026-27",
                "demand_no": 42,
                "url": "https://www.indiabudget.gov.in/budget2026-27/doc/eb/sbe42.pdf",
                "sha256": SHA_B,
            }
            payload["secondary_url"] = "https://www.indiabudget.gov.in/budget2026-27/doc/eb/sbe42.pdf"
            payload["secondary_expected_sha256"] = SHA_B
            payload["context"]["secondary_document"] = "pages"
        return {
            "id": tid,
            "title": f"Union Budget check {tid}",
            "instructions": "Run UB1 deterministic comparison.",
            "dataset_key": f"ub-{tid}",
            "estimated_tokens": 50_000,
            "estimate_basis": "1 turn",
            "financial_quantity_type": "budget_and_treasury_expenditure",
            "payload": payload,
        }

    line_re_1 = {"key": "l1", "estimates": [{"number": "1.01", "page": 1, "name": "Scheme One"}]}
    line_re_2 = {"key": "l2", "estimates": [{"number": "1.02", "page": 1, "name": "Scheme Two"}]}
    line_act_1 = {
        "key": "l1",
        "estimates": [{"number": "1.01", "page": 1, "name": "Scheme One"}],
        "actuals": [{"number": "1.01", "page": 1, "name": "Scheme One"}],
    }

    proj_v1 = _make_project(
        slug="union-budget-unspent-funds",
        methodology_code="UB1",
        priority=5,
        tasks=[_ub_task("ub-re-1", [line_re_1])],
    )
    (pdir / "union-budget-unspent-funds.json").write_text(json.dumps(proj_v1), encoding="utf-8")
    try:
        assert sync_projects(db, pdir)["changed"] is True
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET status = 'completed', completed_at = '2026-12-01T00:00:00Z' WHERE id = 'prj-ub-re-1'"
            )

        # R4-HIGH-23: Actuals-vs-BE upgrade for same line l1 MUST NOT be dropped!
        # R3-039: Queued RE batch [l1, l2] must filter out already-completed RE line l1 leaving only [l2]!
        proj_v2 = _make_project(
            slug="union-budget-unspent-funds",
            methodology_code="UB1",
            priority=5,
            tasks=[
                _ub_task("ub-re-1", [line_re_1]),
                _ub_task("ub-re-batch", [line_re_1, line_re_2]),
                _ub_task("ub-act-1", [line_act_1], with_actuals=True),
            ],
        )
        (pdir / "union-budget-unspent-funds.json").write_text(json.dumps(proj_v2), encoding="utf-8")
        assert sync_projects(db, pdir)["changed"] is True

        with db.read() as conn:
            act_row = conn.execute("SELECT id, payload_json FROM tasks WHERE id = 'prj-ub-act-1'").fetchone()
            assert act_row is not None, "Actuals-vs-BE upgrade task was wrongly dropped after BE-vs-RE completion!"
            batch_row = conn.execute("SELECT payload_json FROM tasks WHERE id = 'prj-ub-re-batch'").fetchone()
            assert batch_row is not None
            batch_lines = json.loads(batch_row["payload_json"])["context"]["union_budget"]["lines"]
            assert [ln["key"] for ln in batch_lines] == ["l2"]

        # R3-039: Changing project priority must NOT restore already-completed line l1 into queued task!
        proj_v3 = copy.deepcopy(proj_v2)
        proj_v3["priority"] = 2
        (pdir / "union-budget-unspent-funds.json").write_text(json.dumps(proj_v3), encoding="utf-8")
        assert sync_projects(db, pdir)["changed"] is True

        with db.read() as conn:
            batch_row2 = conn.execute("SELECT payload_json FROM tasks WHERE id = 'prj-ub-re-batch'").fetchone()
            assert batch_row2 is not None
            batch_lines2 = json.loads(batch_row2["payload_json"])["context"]["union_budget"]["lines"]
            assert [ln["key"] for ln in batch_lines2] == ["l2"], "Sync restored already-completed line l1!"
    finally:
        db.close()


def test_r3_040_validation_error_does_not_archive_existing_project(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "r3_040.db")
    pdir = tmp_path / "projects"
    pdir.mkdir()
    (pdir / "proj-alpha.json").write_text(json.dumps(_make_project("proj-alpha")), encoding="utf-8")
    (pdir / "proj-beta.json").write_text(json.dumps(_make_project("proj-beta")), encoding="utf-8")
    try:
        assert sync_projects(db, pdir)["synced"] == 2

        # Corrupt proj-beta.json on disk -> MUST NOT archive proj-beta!
        (pdir / "proj-beta.json").write_text("{not valid json", encoding="utf-8")
        res = sync_projects(db, pdir)
        assert len(res["skipped"]) == 1 and res["skipped"][0]["file"] == "proj-beta.json"
        with db.read() as conn:
            status_beta = conn.execute("SELECT status FROM missions WHERE slug = 'proj-beta'").fetchone()["status"]
        assert status_beta == "active", "Validation error wrongly archived last working copy of proj-beta!"

        # Genuinely delete proj-beta.json from disk -> NOW it should be archived!
        (pdir / "proj-beta.json").unlink()
        sync_projects(db, pdir)
        with db.read() as conn:
            status_beta2 = conn.execute("SELECT status FROM missions WHERE slug = 'proj-beta'").fetchone()["status"]
        assert status_beta2 == "archived"
    finally:
        db.close()


def test_r3_041_moving_task_between_projects_transfers_or_reports_conflict(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "r3_041.db")
    pdir = tmp_path / "projects"
    pdir.mkdir()
    shared_task = _make_project("proj-z")["tasks"][0]
    shared_task["id"] = "movable-task-1"
    proj_a = _make_project("proj-a", tasks=[{**shared_task, "id": "proj-a-orig"}])
    proj_z = _make_project("proj-z", tasks=[shared_task])
    (pdir / "proj-a.json").write_text(json.dumps(proj_a), encoding="utf-8")
    (pdir / "proj-z.json").write_text(json.dumps(proj_z), encoding="utf-8")
    try:
        assert sync_projects(db, pdir)["synced"] == 2

        # Move queued movable-task-1 from proj-z to proj-a (alphabetically BEFORE proj-z!)
        proj_a_moved = _make_project("proj-a", tasks=[shared_task])
        proj_z_other = _make_project("proj-z", tasks=[{**shared_task, "id": "proj-z-new"}])
        (pdir / "proj-a.json").write_text(json.dumps(proj_a_moved), encoding="utf-8")
        (pdir / "proj-z.json").write_text(json.dumps(proj_z_other), encoding="utf-8")
        res = sync_projects(db, pdir)
        assert res["changed"] is True
        with db.read() as conn:
            trow = conn.execute("SELECT mission_slug, status FROM tasks WHERE id = 'prj-movable-task-1'").fetchone()
            ma = conn.execute("SELECT total_tasks FROM missions WHERE slug = 'proj-a'").fetchone()
        assert trow is not None and trow["mission_slug"] == "proj-a" and trow["status"] == "queued"
        assert ma["total_tasks"] == 1

        # If task is COMPLETED in active proj-a and someone moves it to proj-z, surface a clear diagnostic!
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET status = 'completed', completed_at = '2026-12-01T00:00:00Z' "
                "WHERE id = 'prj-movable-task-1'"
            )
        proj_a_without = _make_project("proj-a", tasks=[{**shared_task, "id": "proj-a-replacement"}])
        proj_z_takes = _make_project("proj-z", tasks=[shared_task])
        (pdir / "proj-a.json").write_text(json.dumps(proj_a_without), encoding="utf-8")
        (pdir / "proj-z.json").write_text(json.dumps(proj_z_takes), encoding="utf-8")
        res2 = sync_projects(db, pdir)
        assert res2.get("task_conflicts"), f"Expected task_conflicts diagnostic, got {res2}"
        assert res2["task_conflicts"][0]["task_id"] == "prj-movable-task-1"
    finally:
        db.close()


def test_r3_042_and_r3_045_json_array_and_invalid_duplicate_isolation(tmp_path: Path) -> None:
    pdir = tmp_path / "projects"
    pdir.mkdir()
    # R3-042: Top-level JSON array must NOT crash catalog load
    (pdir / "array-file.json").write_text("[1, 2, 3]", encoding="utf-8")
    # R3-045: Alphabetically earlier INVALID file sharing task id must NOT disqualify valid file
    bad_proj = _make_project("aaa-broken")
    bad_proj["posted_by"] = {"name": ""}  # individually invalid
    bad_proj["tasks"][0]["id"] = "shared-valid-tid"
    good_proj = _make_project("zzz-valid")
    good_proj["tasks"][0]["id"] = "shared-valid-tid"
    (pdir / "aaa-broken.json").write_text(json.dumps(bad_proj), encoding="utf-8")
    (pdir / "zzz-valid.json").write_text(json.dumps(good_proj), encoding="utf-8")

    files = {pf.path.name: pf for pf in load_project_files(pdir)}
    assert files["array-file.json"].errors
    assert files["aaa-broken.json"].errors
    assert files["zzz-valid.json"].errors == [], f"Valid project was disqualified: {files['zzz-valid.json'].errors}"

    # Two VALID projects sharing a task ID must report errors on BOTH owners
    pdir2 = tmp_path / "projects_dup"
    pdir2.mkdir()
    v1 = _make_project("valid-one")
    v2 = _make_project("valid-two")
    v1["tasks"][0]["id"] = "dup-id-1"
    v2["tasks"][0]["id"] = "dup-id-1"
    (pdir2 / "valid-one.json").write_text(json.dumps(v1), encoding="utf-8")
    (pdir2 / "valid-two.json").write_text(json.dumps(v2), encoding="utf-8")
    files2 = {pf.path.name: pf for pf in load_project_files(pdir2)}
    assert any("dup-id-1" in e and "valid-two.json" in e for e in files2["valid-one.json"].errors)
    assert any("dup-id-1" in e and "valid-one.json" in e for e in files2["valid-two.json"].errors)


def test_r3_043_manifest_task_ending_in_r2_updates_and_retires_while_hub_r2_stays(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "r3_043.db")
    pdir = tmp_path / "projects"
    pdir.mkdir()
    proj = _make_project("r2-proj")
    proj["tasks"][0]["id"] = "delhi-budget-r2"
    (pdir / "r2-proj.json").write_text(json.dumps(proj), encoding="utf-8")
    try:
        assert sync_projects(db, pdir)["synced"] == 1
        # Insert a real Hub-spawned -r2 task carrying second_model_for_task_id
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type,
                    title, instructions, payload_json, excluded_handles_json, status,
                    dataset_key, financial_quantity_type, work_type, created_at, updated_at
                ) VALUES (
                    'prj-real-read-r2', 'project-r2-proj', 'r2-proj', 'R1', 'anomaly_scan',
                    'Hub R2 check', 'Verify read',
                    '{"context":{"reading":{"second_model_for_task_id":"prj-real-read"}}}',
                    '[]', 'queued', 'k-r2', 'not_applicable', 'extract_data',
                    '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'
                )
                """
            )

        # Update instructions on manifest task ending in -r2 -> MUST update!
        proj["tasks"][0]["instructions"] = "Updated instructions for manifest -r2 task."
        (pdir / "r2-proj.json").write_text(json.dumps(proj), encoding="utf-8")
        sync_projects(db, pdir)
        with db.read() as conn:
            row = conn.execute("SELECT instructions FROM tasks WHERE id = 'prj-delhi-budget-r2'").fetchone()
            hub_row = conn.execute("SELECT id FROM tasks WHERE id = 'prj-real-read-r2'").fetchone()
        assert row["instructions"] == "Updated instructions for manifest -r2 task."
        assert hub_row is not None

        # Remove manifest -r2 task -> MUST be retired/deleted, while hub -r2 stays!
        proj["tasks"][0]["id"] = "delhi-budget-v3"
        (pdir / "r2-proj.json").write_text(json.dumps(proj), encoding="utf-8")
        sync_projects(db, pdir)
        with db.read() as conn:
            gone = conn.execute("SELECT id FROM tasks WHERE id = 'prj-delhi-budget-r2'").fetchone()
            hub_kept = conn.execute("SELECT id FROM tasks WHERE id = 'prj-real-read-r2'").fetchone()
        assert gone is None
        assert hub_kept is not None
    finally:
        db.close()


def test_r3_044_leased_task_instruction_correction_preserved_without_breaking_lease(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "r3_044.db")
    pdir = tmp_path / "projects"
    pdir.mkdir()
    proj = _make_project("lease-proj")
    (pdir / "lease-proj.json").write_text(json.dumps(proj), encoding="utf-8")
    try:
        sync_projects(db, pdir)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET status = 'claimed', lease_id = 'lease-active-1' "
                "WHERE id = 'prj-lease-proj-t1'"
            )
        # Update instructions only (payload unchanged)
        proj["tasks"][0]["instructions"] = "Corrected instructions for volunteer reassignment."
        (pdir / "lease-proj.json").write_text(json.dumps(proj), encoding="utf-8")
        sync_projects(db, pdir)

        with db.read() as conn:
            trow = conn.execute(
                "SELECT status, lease_id, instructions FROM tasks WHERE id = 'prj-lease-proj-t1'"
            ).fetchone()
        assert trow["status"] == "claimed"
        assert trow["lease_id"] == "lease-active-1"
        assert trow["instructions"] == "Corrected instructions for volunteer reassignment."
    finally:
        db.close()


def test_r4_med_19_whitespace_path_traversal_and_github_immutability_bypasses() -> None:
    # 1. Leading whitespace path traversal in R1 page_texts_path
    proj_r1 = _make_project(slug="r1-path-test", methodology_code="R1")
    proj_r1["tasks"][0]["payload"]["context"] = {
        "reading": {
            "document_type": "sbe",
            "page_texts_path": " /etc/passwd",
            "page_texts_sha256": SHA_A,
        }
    }
    errs_r1 = validate_project(proj_r1, filename_stem="r1-path-test")
    assert any("page_texts_path" in e for e in errs_r1), errs_r1

    # 2. GitHub immutability bypasses: %2e%2e traversal, ?raw=1, ?raw=true, unpinned gist
    bad_urls = [
        f"https://raw.githubusercontent.com/org/repo/{COMMIT_40}/%2e%2e/main/evil.csv",
        "https://github.com/org/repo/blob/main/data.csv?raw=1",
        "https://github.com/org/repo/blob/main/data.csv?raw=true",
        "https://gist.githubusercontent.com/alice/deadbeef1234/raw/data.csv",
    ]
    for bad in bad_urls:
        proj = _make_project()
        proj["tasks"][0]["payload"]["retrieval_url"] = bad
        errs = validate_project(proj, filename_stem=proj["slug"])
        assert errs, f"Expected GitHub immutability error for {bad!r}"

    # Pinned gist URL with 40-char commit SHA passes
    proj_ok_gist = _make_project()
    proj_ok_gist["tasks"][0]["payload"]["retrieval_url"] = (
        f"https://gist.githubusercontent.com/alice/deadbeef1234/raw/{COMMIT_40}/data.csv"
    )
    assert validate_project(proj_ok_gist, filename_stem=proj_ok_gist["slug"]) == []


def test_r4_med_21_rename_preserves_lease_reset_clears_output_headers_and_bns(tmp_path: Path) -> None:
    # 1. Rename updates payload_json.project_slug so active lease is NOT reset
    db = Database(db_path=tmp_path / "r4_med_21.db")
    pdir = tmp_path / "projects"
    pdir.mkdir()
    old_proj = _make_project("old-slug")
    old_proj["tasks"][0]["id"] = "keep-lease-1"
    old_proj["tasks"][0]["dataset_key"] = "shared-dataset-key"
    (pdir / "old-slug.json").write_text(json.dumps(old_proj), encoding="utf-8")
    try:
        sync_projects(db, pdir)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET status = 'claimed', lease_id = 'lease-keep-1', "
                "output_json = '{\"stale\":true}', settlement_idempotency_key = 'idem-1', "
                "settlement_response_json = '{\"old\":1}' WHERE id = 'prj-keep-lease-1'"
            )
        (pdir / "old-slug.json").unlink()
        new_proj = _make_project("new-slug", formerly=["old-slug"])
        new_proj["tasks"][0]["id"] = "keep-lease-1"
        new_proj["tasks"][0]["dataset_key"] = "shared-dataset-key"
        (pdir / "new-slug.json").write_text(json.dumps(new_proj), encoding="utf-8")
        sync_projects(db, pdir)

        with db.read() as conn:
            row = conn.execute(
                "SELECT status, lease_id, mission_slug, payload_json FROM tasks WHERE id = 'prj-keep-lease-1'"
            ).fetchone()
        assert row["mission_slug"] == "new-slug"
        assert row["status"] == "claimed"
        assert row["lease_id"] == "lease-keep-1"
        assert json.loads(row["payload_json"])["project_slug"] == "new-slug"

        # 2. Payload change resets claimed lease AND clears output_json / idempotency columns
        new_proj["tasks"][0]["payload"]["expected_sha256"] = SHA_B
        (pdir / "new-slug.json").write_text(json.dumps(new_proj), encoding="utf-8")
        sync_projects(db, pdir)
        with db.read() as conn:
            row2 = conn.execute(
                "SELECT status, lease_id, output_json, settlement_idempotency_key, settlement_response_json "
                "FROM tasks WHERE id = 'prj-keep-lease-1'"
            ).fetchone()
        assert row2["status"] == "queued"
        assert row2["lease_id"] is None
        assert row2["output_json"] is None
        assert row2["settlement_idempotency_key"] is None
        assert row2["settlement_response_json"] is None
    finally:
        db.close()

    # 3. list_active_project_headers guards malformed JSON and excludes paused projects
    hdir = tmp_path / "headers"
    hdir.mkdir()
    (hdir / "active-one.json").write_text(json.dumps(_make_project("active-one", status="active")), encoding="utf-8")
    (hdir / "paused-one.json").write_text(json.dumps(_make_project("paused-one", status="paused")), encoding="utf-8")
    (hdir / "broken.json").write_text("{malformed json", encoding="utf-8")
    headers = list_active_project_headers(hdir)
    assert [h["slug"] for h in headers] == ["active-one"]

    # 4. BNS neutrality checks on estimate_basis, sources, posted_by.handle, payload.context
    for mutate_label, mutator in (
        ("estimate_basis", lambda p: p["tasks"][0].__setitem__("estimate_basis", "detecting scam budget")),
        ("sources", lambda p: p["sources"][0].__setitem__("name", "Corrupt Registry Dump")),
        ("posted_by.handle", lambda p: p["posted_by"].__setitem__("handle", "@fraud_watch")),
        ("payload.context", lambda p: p["tasks"][0]["payload"].__setitem__("context", {"note": "check bribery"})),
    ):
        p = _make_project()
        mutator(p)
        errs = validate_project(p, filename_stem=p["slug"])
        assert any("accusatory term" in e for e in errs), f"BNS check missed {mutate_label}: {errs}"

    # 5. _validation_code_digest executes cleanly and is deterministic
    d1 = _validation_code_digest()
    d2 = _validation_code_digest()
    assert len(d1) == 64 and d1 == d2


def test_r4_low_05_chunked_archiving_above_sqlite_999_var_limit(tmp_path: Path) -> None:
    db = Database(db_path=tmp_path / "r4_low_05.db")
    pdir = tmp_path / "projects"
    pdir.mkdir()
    (pdir / "keep-me.json").write_text(json.dumps(_make_project("keep-me")), encoding="utf-8")
    try:
        # Pre-seed 1,050 community missions (> SQLite 999 parameter limit)
        rows = [
            (
                f"project-legacy-{i:04d}",
                f"legacy-{i:04d}",
                f"Legacy {i}",
                "Desc",
                "budget",
                "M5",
                "Union",
                "MoF",
                "active",
                "2026-01-01T00:00:00Z",
            )
            for i in range(1050)
        ]
        with db.transaction() as conn:
            conn.executemany(
                """
                INSERT INTO missions (
                    id, slug, title, description, pillar, methodology_code,
                    jurisdiction, ministry_or_authority, status, created_at, is_community_project
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                """,
                rows,
            )
        res = sync_projects(db, pdir)
        assert res["changed"] is True and res["synced"] == 1
        with db.read() as conn:
            archived_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM missions WHERE is_community_project = 1 AND status = 'archived'"
            ).fetchone()["c"]
            active_slugs = [
                r["slug"]
                for r in conn.execute(
                    "SELECT slug FROM missions WHERE is_community_project = 1 AND status != 'archived'"
                ).fetchall()
            ]
        assert archived_cnt == 1050
        assert active_slugs == ["keep-me"]
    finally:
        db.close()
