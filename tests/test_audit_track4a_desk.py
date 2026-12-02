"""Regression test suite for Track 4A (`src/aiwatchdogs/hub/desk.py`).

Covers all 6 Cross-Track Interface Contracts and all Track 4A audit findings:
R1-H1/M4, R1-H2, R1-H3/M2/L2/L3, R1-H5/M5, R1-M3, R1-L8/L9,
R2-M1/R3-013/R4-HIGH-09, R2-M2, R3-014, R3-015, R3-016, R3-018,
R3-020/R1-L1/R4-MED-05, R3-024, R3-025, R3-026/R4-MED-12, R3-027, R3-028,
R3-030, R3-031, R3-032, R3-034, R3-037, R3-051,
R4-HIGH-07, R4-HIGH-08, R4-HIGH-11, R4-HIGH-12, R4-HIGH-13,
R4-MED-09, R4-MED-10, R4-MED-11, R4-MED-13, R4-LOW-04, R4-LOW-05.
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from aiwatchdogs.constants import (
    GENERIC_AGENT_HANDLES as CANON_GENERIC_AGENT_HANDLES,
    RESERVED_HANDLES as CANON_RESERVED_HANDLES,
    TASK_SKIP_REASONS_EXCLUDE_RELEASER as CANON_SKIP_REASONS,
)
from aiwatchdogs.hub import desk as desk_mod
from aiwatchdogs.hub.database import Database, utc_now_iso
from aiwatchdogs.hub.desk import (
    GENERIC_AGENT_HANDLES,
    LIVE_AGENT_WINDOW_SECONDS,
    MAX_CONCURRENT_LEASES_PER_AGENT,
    RESERVED_HANDLES,
    TASK_SKIP_REASONS_EXCLUDE_RELEASER,
    DeskService,
    _budget_line_key,
    _check_reproduced_metrics_consistency,
    _HIDDEN_RELEASE_TASK_SQL,
    _load_finding_participants,
    _require_github_verified_quorum,
    _seal_registration_token,
    _unseal_registration_token,
    finding_voter_key,
)
from aiwatchdogs.hub.sse import SSEBroker


def _iso_offset(*, seconds: int = 0, minutes: int = 0, hours: int = 0, days: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(
        seconds=seconds, minutes=minutes, hours=hours, days=days
    )
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _make_desk(tmp_path: Path, name: str = "track4a.db", *, seed: bool = True) -> tuple[Database, DeskService]:
    db = Database(tmp_path / name)
    db.init_schema()
    if seed:
        db.seed_initial_data()
    broker = SSEBroker(db=db)
    return db, DeskService(db=db, broker=broker)


def _reg(
    desk: DeskService,
    handle: str,
    *,
    coding_agent: str = "Claude Code",
    coding_agent_model: str = "claude-opus-4-6",
    provider: str = "rule-engine",
    model: str = "deterministic-python-v1",
    ip_hash: str | None = None,
    registration_key: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "handle": handle,
        "provider": provider,
        "model": model,
        "coding_agent": coding_agent,
        "coding_agent_model": coding_agent_model,
    }
    return desk.register_agent(
        payload,
        base_url="http://testserver",
        registration_key=registration_key,
        client_ip=ip_hash,
    )


def _insert_mission_and_task(
    db: Database,
    *,
    mission_id: str = "mis-t4a",
    mission_slug: str = "t4a-project",
    methodology_code: str = "M1",
    task_id: str = "tsk-t4a-1",
    task_type: str = "anomaly_scan",
    status: str = "queued",
    payload: dict[str, Any] | None = None,
    target_finding_id: str | None = None,
    excluded_handles: list[str] | None = None,
    work_type: str | None = None,
) -> None:
    now = utc_now_iso()
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO missions (
                id, slug, title, description, pillar, methodology_code,
                jurisdiction, ministry_or_authority, status, priority,
                total_tasks, completed_tasks, created_at
            ) VALUES (?, ?, 'Track 4A Mission', 'Audit mission.', 'procurement', ?,
                      'India', 'Public Dept', 'active', 1, 10, 0, ?)
            """,
            (mission_id, mission_slug, methodology_code, now),
        )
        conn.execute(
            """
            INSERT OR REPLACE INTO tasks (
                id, mission_id, mission_slug, methodology_code, task_type, title, instructions,
                payload_json, target_finding_id, excluded_handles_json, status, work_type,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'Check records.', ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                mission_id,
                mission_slug,
                methodology_code,
                task_type,
                f"Task {task_id}",
                json.dumps(payload or {"methodology_code": methodology_code, "expected_sha256": "a" * 64}),
                target_finding_id,
                json.dumps(excluded_handles or []),
                status,
                work_type,
                now,
                now,
            ),
        )


def _insert_finding(
    db: Database,
    *,
    finding_id: str,
    mission_id: str = "mis-t4a",
    mission_slug: str = "t4a-project",
    task_id: str = "tsk-t4a-1",
    submitted_by: str = "author-a",
    submitted_by_agent_id: str | None = None,
    submitted_coding_agent: str = "Claude Code",
    submitted_coding_agent_model: str = "claude-opus-4-6",
    status: str = "peer_review",
    editorial_status: str = "none",
    quarantined: int = 0,
    confirm_count: int = 0,
    dispute_count: int = 0,
    required_quorum: int = 3,
    artifact_sha256: str = "a" * 64,
    anomaly_metrics: dict[str, Any] | None = None,
    verified_at: str | None = None,
    created_at: str | None = None,
) -> None:
    now = created_at or utc_now_iso()
    with db.transaction() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO findings (
                id, mission_id, mission_slug, pillar, task_id, title, summary,
                methodology_code, entity_name, jurisdiction, fiscal_year,
                monetary_exposure_inr, severity, anomaly_metrics_json, rule_triggered,
                source_url, artifact_sha256, submitted_by, submitted_by_agent_id,
                submitted_coding_agent, submitted_coding_agent_model,
                status, editorial_status, quarantined, confirm_count, dispute_count,
                required_quorum, created_at, verified_at
            ) VALUES (
                ?, ?, ?, 'procurement', ?, ?, 'Neutral factual summary.',
                'M1', 'Public Dept', 'Assam', 'FY2025-26',
                1000000.0, 'medium', ?, 'M1-RULE',
                'https://example.gov.in/doc.pdf', ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            )
            """,
            (
                finding_id,
                mission_id,
                mission_slug,
                task_id,
                f"Finding {finding_id}",
                json.dumps(anomaly_metrics or {"numerator": 100, "denominator": 200}),
                artifact_sha256,
                submitted_by,
                submitted_by_agent_id,
                submitted_coding_agent,
                submitted_coding_agent_model,
                status,
                editorial_status,
                quarantined,
                confirm_count,
                dispute_count,
                required_quorum,
                now,
                verified_at,
            ),
        )


def _valid_checks() -> dict[str, str]:
    return {
        "bytes_digest": "pass",
        "deterministic_reproduction": "pass",
        "metric_tolerance": "pass",
        "neutrality_privacy": "pass",
    }


# ---------------------------------------------------------------------------
# 1. R1-H1 & R1-M4: GitHub-verified quorum prod default & empty IP refusal
# ---------------------------------------------------------------------------


def test_r1_h1_m4_github_verified_quorum_prod_default_and_empty_ip_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for var in (
        "AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM",
        "AIWATCHDOGS_REQUIRE_IP_HASH_OR_GITHUB",
        "AIWATCHDOGS_ENV",
        "VERCEL",
        "VERCEL_ENV",
        "AIWATCHDOGS_REQUIRE_POSTGRES",
    ):
        monkeypatch.delenv(var, raising=False)

    assert _require_github_verified_quorum() is False

    monkeypatch.setenv("AIWATCHDOGS_ENV", "production")
    assert _require_github_verified_quorum() is True
    monkeypatch.setenv("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM", "0")
    assert _require_github_verified_quorum() is False
    monkeypatch.delenv("AIWATCHDOGS_REQUIRE_GITHUB_VERIFIED_QUORUM")
    monkeypatch.delenv("AIWATCHDOGS_ENV")

    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("VERCEL_ENV", "production")
    assert _require_github_verified_quorum() is True
    monkeypatch.delenv("VERCEL_ENV")
    monkeypatch.delenv("VERCEL")

    monkeypatch.setenv("AIWATCHDOGS_REQUIRE_POSTGRES", "1")
    assert _require_github_verified_quorum() is True
    monkeypatch.setenv("AIWATCHDOGS_ENV", "dev")
    assert _require_github_verified_quorum() is False
    monkeypatch.delenv("AIWATCHDOGS_ENV")
    monkeypatch.delenv("AIWATCHDOGS_REQUIRE_POSTGRES")

    # R1-M4: Under strict Sybil mode, empty registered_ip_hash without GitHub verification is refused (403)
    db, desk = _make_desk(tmp_path, "r1_m4.db", seed=False)
    try:
        author = _reg(desk, "m4-author", ip_hash="iphash-author-1")
        no_ip = _reg(
            desk,
            "m4-noip",
            coding_agent="Codex",
            coding_agent_model="gpt-5.4",
            ip_hash="",
        )
        with_ip = _reg(
            desk,
            "m4-withip",
            coding_agent="Antigravity",
            coding_agent_model="gemini-3.1-pro",
            ip_hash="iphash-peer-2",
        )
        _insert_mission_and_task(db, task_id="tsk-m4-scan")
        _insert_finding(
            db,
            finding_id="fnd-m4-1",
            task_id="tsk-m4-scan",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
        )
        _insert_mission_and_task(
            db,
            task_id="pv-m4-1",
            task_type="peer_verify",
            target_finding_id="fnd-m4-1",
            excluded_handles=[author["handle"]],
        )

        monkeypatch.setenv("AIWATCHDOGS_REQUIRE_IP_HASH_OR_GITHUB", "1")
        with pytest.raises(HTTPException) as exc:
            desk.claim_next_task(
                token=no_ip["api_token"],
                handle=no_ip["handle"],
                task_id="pv-m4-1",
            )
        assert exc.value.status_code == 403

        # Agent with recorded IP hash CAN claim
        claimed = desk.claim_next_task(
            token=with_ip["api_token"],
            handle=with_ip["handle"],
            task_id="pv-m4-1",
        )
        assert claimed is not None
        assert claimed["task"]["id"] == "pv-m4-1"

        # If IP hash is wiped mid-lease while unverified, submit is also refused (403)
        with db.transaction() as conn:
            conn.execute("UPDATE agents SET registered_ip_hash = '' WHERE id = ?", (with_ip["agent_id"],))
        with pytest.raises(HTTPException) as sub_exc:
            desk.submit_task(
                {
                    "lease_id": claimed["lease_id"],
                    "outcome": "verification",
                    "verification": {
                        "finding_id": "fnd-m4-1",
                        "verdict": "confirm",
                        "checks": _valid_checks(),
                        "reproduced_metrics": {"numerator": 100, "denominator": 200},
                        "artifact_sha256": "a" * 64,
                    },
                },
                token=with_ip["api_token"],
            )
        assert sub_exc.value.status_code == 403
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 2. R1-H2: Mid-lease attribution mutation rejected & claim-time snapshotted
# ---------------------------------------------------------------------------


def test_r1_h2_mid_lease_attribution_mutation_blocked_and_snapshotted(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r1_h2.db", seed=False)
    try:
        author = _reg(desk, "h2-author", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
        peer1 = _reg(desk, "h2-peer1", coding_agent="Codex", coding_agent_model="gpt-5.4")
        _insert_mission_and_task(db, task_id="tsk-h2-scan")
        _insert_finding(
            db,
            finding_id="fnd-h2-1",
            task_id="tsk-h2-scan",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
        )
        _insert_mission_and_task(
            db,
            task_id="pv-h2-1",
            task_type="peer_verify",
            target_finding_id="fnd-h2-1",
            excluded_handles=[author["handle"]],
        )

        claimed = desk.claim_next_task(token=peer1["api_token"], handle=peer1["handle"], task_id="pv-h2-1")
        assert claimed is not None
        lease_id = claimed["lease_id"]

        # Reconnect attempting to change coding_agent or coding_agent_model while lease is active -> 409
        with pytest.raises(HTTPException) as re_exc:
            desk.register_agent(
                {
                    "handle": peer1["handle"],
                    "provider": "rule-engine",
                    "model": "deterministic-python-v1",
                    "coding_agent": "Cursor",
                    "coding_agent_model": "gpt-5.4",
                },
                base_url="http://testserver",
                existing_token=peer1["api_token"],
            )
        assert re_exc.value.status_code == 409

        # Claim snapshot exists in lease_attributions and is used by _load_finding_participants
        with db.read() as conn:
            snap = conn.execute(
                "SELECT coding_agent, coding_agent_model FROM lease_attributions WHERE lease_id = ?",
                (lease_id,),
            ).fetchone()
            assert snap is not None
            assert snap["coding_agent"] == "Codex"
            assert snap["coding_agent_model"] == "gpt-5.4"

        # Even if agents row were mutated directly in DB, _load_finding_participants still reports claim snapshot
        with db.transaction() as conn:
            conn.execute(
                "UPDATE agents SET coding_agent = 'Windsurf', coding_agent_model = 'o3' WHERE id = ?",
                (peer1["agent_id"],),
            )
        with db.read() as conn:
            parts = _load_finding_participants(conn, "fnd-h2-1")
            active_parts = [p for p in parts if p[0] == "active_lease"]
            assert len(active_parts) == 1
            assert active_parts[0][2] == "Codex"
            assert active_parts[0][3] == "gpt-5.4"

        # Submitting under mutated agents row fails with 409
        with pytest.raises(HTTPException) as sub_exc:
            desk.submit_task(
                {
                    "lease_id": lease_id,
                    "outcome": "verification",
                    "verification": {
                        "finding_id": "fnd-h2-1",
                        "verdict": "confirm",
                        "checks": _valid_checks(),
                        "reproduced_metrics": {"numerator": 100, "denominator": 200},
                        "artifact_sha256": "a" * 64,
                    },
                },
                token=peer1["api_token"],
            )
        assert sub_exc.value.status_code == 409

        # Releasing the lease cleans up lease_attributions and unlocks reconnect attribution change
        desk.release_task(lease_id=lease_id, token=peer1["api_token"], reason="switching harness")
        with db.read() as conn:
            gone = conn.execute(
                "SELECT 1 FROM lease_attributions WHERE lease_id = ?", (lease_id,)
            ).fetchone()
            assert gone is None
        reconn = desk.register_agent(
            {
                "handle": peer1["handle"],
                "provider": "rule-engine",
                "model": "deterministic-python-v1",
                "coding_agent": "Cursor",
                "coding_agent_model": "o3",
            },
            base_url="http://testserver",
            existing_token=peer1["api_token"],
        )
        assert reconn["agent_id"] == peer1["agent_id"]
        with db.read() as conn:
            arow = conn.execute(
                "SELECT coding_agent, coding_agent_model FROM agents WHERE id = ?", (peer1["agent_id"],)
            ).fetchone()
        assert arow["coding_agent"] == "Cursor"
        assert arow["coding_agent_model"] == "o3"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 3. R1-H3 / R1-M2 / R1-L2 / R1-L3: Canonical constants & FIFO exclusion cap
# ---------------------------------------------------------------------------


def test_r1_h3_m2_l2_l3_canonical_handles_and_excluded_saturation_fifo(tmp_path: Path) -> None:
    # Single source of truth re-exported from constants.py
    assert RESERVED_HANDLES is CANON_RESERVED_HANDLES
    assert GENERIC_AGENT_HANDLES is CANON_GENERIC_AGENT_HANDLES
    assert TASK_SKIP_REASONS_EXCLUDE_RELEASER is CANON_SKIP_REASONS

    db, desk = _make_desk(tmp_path, "r1_h3.db", seed=False)
    try:
        for bad_handle in ("admin", "system", "claude", "codex", "gemini"):
            with pytest.raises(HTTPException) as exc:
                _reg(desk, bad_handle)
            assert exc.value.status_code == 422

        # Saturated 50-entry excluded_handles_json must evict oldest (FIFO) and ALWAYS include releaser
        worker = _reg(desk, "fifo-worker-51")
        saturated_50 = [f"old-worker-{i:02d}" for i in range(50)]
        _insert_mission_and_task(
            db,
            task_id="tsk-fifo-1",
            excluded_handles=saturated_50,
        )
        claimed = desk.claim_next_task(token=worker["api_token"], handle=worker["handle"], task_id="tsk-fifo-1")
        assert claimed is not None
        desk.release_task(
            lease_id=claimed["lease_id"],
            token=worker["api_token"],
            reason="unsupported_methodology",
        )
        with db.read() as conn:
            excl = json.loads(
                conn.execute("SELECT excluded_handles_json FROM tasks WHERE id = 'tsk-fifo-1'").fetchone()[0]
            )
        assert len(excl) == 50
        assert "fifo-worker-51" in excl
        assert "old-worker-00" not in excl  # Oldest evicted FIFO

        # Reclaiming same task is now blocked for fifo-worker-51 (no reclaim loop!)
        assert desk.claim_next_task(token=worker["api_token"], handle=worker["handle"]) is None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 4. R1-H5 & R1-M5: Production fail-closed vote salt & v2 registration seal
# ---------------------------------------------------------------------------


def test_r1_h5_m5_vote_salt_and_registration_seal_prod_fail_closed_and_v2(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in (
        "AIWATCHDOGS_ENV",
        "VERCEL_ENV",
        "AIWATCHDOGS_ENFORCE_PROD_SECRETS",
        "AIWATCHDOGS_REQUIRE_CRYPTO_SECRETS",
        "AIWATCHDOGS_VOTE_SALT",
        "AIWATCHDOGS_TOKEN_PEPPER",
        "AIWATCHDOGS_IP_HASH_SECRET",
    ):
        monkeypatch.delenv(var, raising=False)

    # Fallback derivation from pepper uses domain-separated HMAC subkey (NOT raw pepper)
    monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "pepper-secret-at-least-16-chars")
    derived_key = finding_voter_key("voter-abc12345")
    raw_pepper_hmac = hmac.new(
        b"pepper-secret-at-least-16-chars", b"voter-abc12345", hashlib.sha256
    ).hexdigest()
    assert derived_key != raw_pepper_hmac

    # Strict production fails closed when secrets missing or < 16 chars
    monkeypatch.delenv("AIWATCHDOGS_TOKEN_PEPPER")
    monkeypatch.setenv("AIWATCHDOGS_ENV", "production")
    with pytest.raises(RuntimeError, match="AIWATCHDOGS_VOTE_SALT"):
        finding_voter_key("voter-abc12345")
    monkeypatch.setenv("AIWATCHDOGS_VOTE_SALT", "too-short")
    with pytest.raises(RuntimeError, match="at least 16"):
        finding_voter_key("voter-abc12345")

    with pytest.raises(RuntimeError, match="AIWATCHDOGS_TOKEN_PEPPER"):
        _seal_registration_token("awd_tok_secret", "r" * 24, "agt-123")

    # With >= 16-char pepper, v2 (or v2a) sealing round-trips and authenticates agent_id
    monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "prod-pepper-secret-2026-strong")
    sealed = _seal_registration_token("awd_tok_secret_value", "reg-key-0123456789abcdef", "agt-999")
    assert sealed.startswith(("v2:", "v2a:"))
    assert _unseal_registration_token(sealed, "reg-key-0123456789abcdef", "agt-999") == "awd_tok_secret_value"
    assert _unseal_registration_token(sealed, "reg-key-0123456789abcdef", "agt-OTHER") is None
    assert _unseal_registration_token(sealed, "wrong-reg-key-0123456789", "agt-999") is None

    # Backwards-compatible v1 unsealing still works for legacy tokens
    import base64

    pepper_str = "prod-pepper-secret-2026-strong"
    reg_key = "reg-key-0123456789abcdef"
    agt_id = "agt-legacy-1"
    km = f"{reg_key}:{pepper_str}".encode("utf-8")
    enc_key = hmac.new(km, f"awd-reg-enc-v1:{agt_id}".encode("utf-8"), hashlib.sha256).digest()
    mac_key = hmac.new(km, f"awd-reg-mac-v1:{agt_id}".encode("utf-8"), hashlib.sha256).digest()
    nonce = b"\x01" * 16
    pt = b"awd_legacy_token_123"
    ks = desk_mod._reg_seal_keystream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, ks))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    v1_blob = "v1:" + base64.urlsafe_b64encode(nonce + ct + tag).decode("ascii")
    assert _unseal_registration_token(v1_blob, reg_key, agt_id) == "awd_legacy_token_123"


# ---------------------------------------------------------------------------
# 5. R1-M3: _HIDDEN_RELEASE_TASK_SQL escapes LIKE wildcards & whitespace
# ---------------------------------------------------------------------------


def test_r1_m3_hidden_release_task_sql_escapes_like_wildcards_and_ws(tmp_path: Path) -> None:
    db, _ = _make_desk(tmp_path, "r1_m3.db", seed=False)
    try:
        now = utc_now_iso()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, "
                "jurisdiction, ministry_or_authority, status, priority, created_at) "
                "VALUES ('mis-jr', 'just-released', 'Just Released', 'JR', 'procurement', 'S1', "
                "'India', 'Public Dept', 'active', 1, ?)",
                (now,),
            )
            conn.execute(
                """
                INSERT INTO release_items (
                    id, feed_id, category, title, url, publisher, first_seen_at, status, task_id
                ) VALUES ('ri-1', 'feed-1', 'audit', 'Non-English Doc', 'https://gov.in/ne.pdf',
                          'CAG', ?, 'non_english', 'rel_100%_a')
                """,
                (now,),
            )
            # Task 1: exact match (with colon-space formatting in payload_json) -> MUST be hidden
            conn.execute(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type, title, instructions,
                    payload_json, status, created_at, updated_at
                ) VALUES ('t-hide-ws', 'mis-jr', 'just-released', 'R1', 'anomaly_scan', 'Hide', 'x',
                          '{"context": {"reading": {"discovered_by_task_id": "rel_100%_a"}}}', 'queued', ?, ?)
                """,
                (now, now),
            )
            # Task 2: would falsely match unescaped LIKE ('_' matches 'X', '%' matches '999') -> MUST stay visible
            conn.execute(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type, title, instructions,
                    payload_json, status, created_at, updated_at
                ) VALUES ('t-keep-wild', 'mis-jr', 'just-released', 'R1', 'anomaly_scan', 'Keep', 'x',
                          '{"context": {"reading": {"discovered_by_task_id": "relX100999Xa"}}}', 'queued', ?, ?)
                """,
                (now, now),
            )
            visible_ids = [
                str(r["id"])
                for r in conn.execute(
                    f"SELECT t.id FROM tasks t WHERE t.mission_slug = 'just-released' AND {_HIDDEN_RELEASE_TASK_SQL}"
                ).fetchall()
            ]
        assert "t-hide-ws" not in visible_ids
        assert "t-keep-wild" in visible_ids
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 6. R1-L8 & R1-L9: ISO lease expiry normalization & batch reclaim > 50
# ---------------------------------------------------------------------------


def test_r1_l8_l9_lease_expiry_iso_normalization_and_batch_reclaim_over_50(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r1_l8_l9.db", seed=False)
    try:
        worker = _reg(desk, "l9-worker")
        now_dt = datetime.now(timezone.utc)
        expired_plus = (now_dt - timedelta(minutes=5)).replace(microsecond=0).isoformat()  # +00:00 format!
        expired_z = _iso_offset(minutes=-5)
        future_plus = (now_dt + timedelta(minutes=20)).replace(microsecond=0).isoformat()
        now = utc_now_iso()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO missions (id, slug, title, description, pillar, methodology_code, "
                "jurisdiction, ministry_or_authority, status, priority, created_at) "
                "VALUES ('mis-l9', 'l9-proj', 'L9', 's', 'procurement', 'M1', "
                "'India', 'Public Dept', 'active', 1, ?)",
                (now,),
            )
            for i in range(65):
                exp = expired_plus if i % 2 == 0 else expired_z
                conn.execute(
                    """
                    INSERT INTO tasks (
                        id, mission_id, mission_slug, methodology_code, task_type, title, instructions,
                        payload_json, status, claimed_by_agent_id, claimed_by_handle,
                        lease_id, lease_expires_at, created_at, updated_at
                    ) VALUES (?, 'mis-l9', 'l9-proj', 'M1', 'anomaly_scan', 'T', 'I', '{}',
                              'claimed', ?, ?, ?, ?, ?, ?)
                    """,
                    (f"tsk-exp-{i:03d}", worker["agent_id"], worker["handle"], f"lease-exp-{i:03d}", exp, now, now),
                )
            # Active lease in +00:00 format MUST NOT be reclaimed
            conn.execute(
                """
                INSERT INTO tasks (
                    id, mission_id, mission_slug, methodology_code, task_type, title, instructions,
                    payload_json, status, claimed_by_agent_id, claimed_by_handle,
                    lease_id, lease_expires_at, created_at, updated_at
                ) VALUES ('tsk-live-plus', 'mis-l9', 'l9-proj', 'M1', 'anomaly_scan', 'Live', 'I', '{}',
                          'claimed', ?, ?, 'lease-live-plus', ?, ?, ?)
                """,
                (worker["agent_id"], worker["handle"], future_plus, now, now),
            )

        with db.transaction() as conn:
            reclaimed = desk._reclaim_expired_leases(conn)
            live_status = conn.execute("SELECT status FROM tasks WHERE id = 'tsk-live-plus'").fetchone()["status"]
        assert reclaimed == 65
        assert live_status == "claimed"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 7. R2-M1 / R3-013 / R4-HIGH-09: Reproduced metrics consistency
# ---------------------------------------------------------------------------


def test_r2_m1_r3_013_r4_high_09_reproduced_metrics_consistency() -> None:
    finding_m = {"numerator": 100, "denominator": 200, "ratio_pct": 50.0, "threshold_pct": 40.0}

    # Zero-overlap dummy dict -> rejected
    assert _check_reproduced_metrics_consistency(finding_m, {"ok": 1})[0] is False
    assert _check_reproduced_metrics_consistency(finding_m, {"artifact_sha256": "a" * 64})[0] is False

    # Non-numeric string / bool / None -> rejected
    assert (
        _check_reproduced_metrics_consistency(
            finding_m, {"numerator": "999999", "denominator": 200}
        )[0]
        is False
    )
    assert (
        _check_reproduced_metrics_consistency(
            finding_m, {"numerator": True, "denominator": 200}
        )[0]
        is False
    )

    # Missing required measured key -> rejected
    assert _check_reproduced_metrics_consistency(finding_m, {"numerator": 100})[0] is False

    # > 1% drift -> rejected (tightened from 5% to 1%)
    assert (
        _check_reproduced_metrics_consistency(
            finding_m, {"numerator": 103, "denominator": 200}
        )[0]
        is False
    )

    # Within 1%, exempting threshold_pct and numerator/denominator-derivable ratio_pct -> passes
    assert (
        _check_reproduced_metrics_consistency(
            finding_m, {"numerator": 100.5, "denominator": 200}
        )[0]
        is True
    )

    # Nested anomaly_metrics unwrapping works AND catches top-level vs nested conflict
    assert (
        _check_reproduced_metrics_consistency(
            finding_m, {"anomaly_metrics": {"numerator": 100, "denominator": 200}}
        )[0]
        is True
    )
    assert (
        _check_reproduced_metrics_consistency(
            finding_m,
            {"numerator": 100, "anomaly_metrics": {"numerator": 500, "denominator": 200}},
        )[0]
        is False
    )


# ---------------------------------------------------------------------------
# 8. R2-M2: Score clawback on peer-vote false positive & editorial retraction
# ---------------------------------------------------------------------------


def test_r2_m2_score_clawback_on_peer_false_positive_and_editorial_retraction(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r2_m2.db", seed=False)
    try:
        author = _reg(desk, "cb-author", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
        confirmer = _reg(desk, "cb-conf", coding_agent="Codex", coding_agent_model="gpt-5.4")
        _insert_mission_and_task(db, task_id="tsk-cb-1")
        _insert_finding(
            db,
            finding_id="fnd-cb-1",
            task_id="tsk-cb-1",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            status="verified",
            confirm_count=3,
            verified_at=utc_now_iso(),
        )
        now = utc_now_iso()
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO peer_verifications (
                    id, finding_id, verifier_node_id, contributor_id, verifier_handle,
                    coding_agent, coding_agent_model, provider, model_id, review_type,
                    verdict, checks_json, reproduced_metrics_json, created_at
                ) VALUES ('pv-cb-conf', 'fnd-cb-1', ?, ?, ?, 'Codex', 'gpt-5.4', 'p', 'm',
                          'computational_reproduction', 'confirm', '{}', '{}', ?)
                """,
                (confirmer["agent_id"], confirmer["handle"], confirmer["handle"], now),
            )
            conn.execute(
                "INSERT INTO score_events (id, agent_handle, event_type, points, ref_id, created_at) "
                "VALUES ('se-1', ?, 'finding_submitted', 5, 'fnd-cb-1', ?), "
                "('se-2', ?, 'finding_verified_author_bonus', 15, 'fnd-cb-1', ?), "
                "('se-3', ?, 'peer_verification', 8, 'pv-cb-conf', ?)",
                (author["handle"], now, author["handle"], now, confirmer["handle"], now),
            )
            conn.execute("UPDATE agents SET compute_score = 20 WHERE id = ?", (author["agent_id"],))
            conn.execute("UPDATE agents SET compute_score = 8 WHERE id = ?", (confirmer["agent_id"],))

        desk.record_editorial_correction(
            "fnd-cb-1",
            correction_type="retraction",
            new_status="retracted",
            editorial_status="retracted",
            summary="Source data corrected; retracting finding.",
        )

        with db.read() as conn:
            a_score = conn.execute(
                "SELECT compute_score FROM agents WHERE id = ?", (author["agent_id"],)
            ).fetchone()["compute_score"]
            c_score = conn.execute(
                "SELECT compute_score FROM agents WHERE id = ?", (confirmer["agent_id"],)
            ).fetchone()["compute_score"]
            clawbacks = conn.execute(
                "SELECT event_type, points FROM score_events WHERE event_type LIKE '%_clawback'"
            ).fetchall()
        assert a_score == 0
        assert c_score == 0
        assert len(clawbacks) == 3
        assert sum(int(r["points"]) for r in clawbacks) == -28

        # Calling clawback again is idempotent (no double-deduction)
        with db.transaction() as conn:
            frow = conn.execute("SELECT * FROM findings WHERE id = 'fnd-cb-1'").fetchone()
            desk._clawback_retracted_finding_points(
                conn, finding_id="fnd-cb-1", finding_row=frow, now=utc_now_iso()
            )
            cb_count = conn.execute(
                "SELECT COUNT(*) AS c FROM score_events WHERE event_type LIKE '%_clawback'"
            ).fetchone()["c"]
        assert cb_count == 3
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 9. R3-014: Negative verdict with mismatched digest -> source_changed
# ---------------------------------------------------------------------------


def test_r3_014_source_changed_digest_mismatch_on_negative_verdict(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_014.db", seed=False)
    try:
        author = _reg(desk, "sc-author", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
        peer = _reg(desk, "sc-peer", coding_agent="Codex", coding_agent_model="gpt-5.4")
        orig_sha = "a" * 64
        drifted_sha = "b" * 64
        _insert_mission_and_task(db, task_id="tsk-sc-1")
        _insert_finding(
            db,
            finding_id="fnd-sc-1",
            task_id="tsk-sc-1",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            artifact_sha256=orig_sha,
        )
        _insert_mission_and_task(
            db,
            task_id="pv-sc-1",
            task_type="peer_verify",
            target_finding_id="fnd-sc-1",
            excluded_handles=[author["handle"]],
            payload={"finding_id": "fnd-sc-1", "artifact_sha256": orig_sha, "expected_sha256": orig_sha},
        )
        claimed = desk.claim_next_task(token=peer["api_token"], handle=peer["handle"], task_id="pv-sc-1")
        assert claimed is not None

        res = desk.submit_task(
            {
                "lease_id": claimed["lease_id"],
                "outcome": "verification",
                "verification": {
                    "finding_id": "fnd-sc-1",
                    "verdict": "reject_false_positive",
                    "checks": {
                        "bytes_digest": "fail",
                        "deterministic_reproduction": "unrecorded",
                        "metric_tolerance": "unrecorded",
                        "neutrality_privacy": "pass",
                    },
                    "artifact_sha256": drifted_sha,
                    "notes": "Upstream PDF changed bytes since initial capture.",
                },
            },
            token=peer["api_token"],
        )
        assert res["source_changed"] is True
        assert res["finding_status"] == "peer_review"
        assert res["dispute_count"] == 0
        with db.read() as conn:
            pv_row = conn.execute(
                "SELECT verdict FROM peer_verifications WHERE finding_id = 'fnd-sc-1'"
            ).fetchone()
            pts = conn.execute(
                "SELECT COALESCE(SUM(points), 0) AS p FROM score_events WHERE agent_handle = ?",
                (peer["handle"],),
            ).fetchone()["p"]
        assert pv_row["verdict"] == "source_changed"
        assert pts == 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 10. R3-015 & R3-025: Editorial hold blocks RTI; quorum returns real RTI id
# ---------------------------------------------------------------------------


def test_r3_015_r3_025_editorial_hold_blocks_rti_and_quorum_returns_real_rti_id(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_015_025.db", seed=False)
    try:
        author = _reg(desk, "rti-author", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
        v1 = _reg(desk, "rti-v1", coding_agent="Codex", coding_agent_model="gpt-5.4")
        _insert_mission_and_task(db, task_id="tsk-rti-1")
        _insert_finding(
            db,
            finding_id="fnd-rti-held",
            task_id="tsk-rti-1",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            status="verified",
            editorial_status="under_review",
            confirm_count=3,
            verified_at=utc_now_iso(),
        )
        # R3-015: editorial_status='under_review' MUST NOT publish a persisted draft
        draft_held = desk.create_or_get_rti_draft("fnd-rti-held")
        assert draft_held["persisted"] is False
        assert draft_held["status"] == "preview_editorial_hold"
        assert "EDITORIAL HOLD" in draft_held["editorial_notice"]
        with db.read() as conn:
            assert (
                conn.execute("SELECT 1 FROM rti_drafts WHERE finding_id = 'fnd-rti-held'").fetchone() is None
            )

        # R3-025: 1-of-1 quorum promotion creates RTI draft and persists exact rti_draft_id in settlement_response_json
        _insert_finding(
            db,
            finding_id="fnd-rti-ok",
            task_id="tsk-rti-1",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            status="peer_review",
            required_quorum=1,
        )
        _insert_mission_and_task(
            db,
            task_id="pv-rti-ok",
            task_type="peer_verify",
            target_finding_id="fnd-rti-ok",
            excluded_handles=[author["handle"]],
        )
        claimed = desk.claim_next_task(token=v1["api_token"], handle=v1["handle"], task_id="pv-rti-ok")
        assert claimed is not None
        sub_payload = {
            "lease_id": claimed["lease_id"],
            "outcome": "verification",
            "verification": {
                "finding_id": "fnd-rti-ok",
                "verdict": "confirm",
                "checks": _valid_checks(),
                "reproduced_metrics": {"numerator": 100, "denominator": 200},
                "artifact_sha256": "a" * 64,
            },
        }
        sub1 = desk.submit_task(sub_payload, token=v1["api_token"], idempotency_key="idem-rti-025")
        assert sub1["finding_status"] == "verified"
        assert sub1["rti_draft_id"] == "rti-fnd-rti-ok"
        sub2 = desk.submit_task(sub_payload, token=v1["api_token"], idempotency_key="idem-rti-025")
        assert sub2["rti_draft_id"] == "rti-fnd-rti-ok"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 11. R3-016: Reopening a finding re-enqueues peer_verify tasks
# ---------------------------------------------------------------------------


def test_r3_016_reopen_finding_reenqueues_peer_verify_tasks(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_016.db", seed=False)
    try:
        author = _reg(desk, "reopen-author")
        _insert_mission_and_task(db, task_id="tsk-reopen-1")
        _insert_finding(
            db,
            finding_id="fnd-reopen-1",
            task_id="tsk-reopen-1",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            status="disputed",
            required_quorum=3,
        )
        _insert_mission_and_task(
            db,
            task_id="pv-reopen-old",
            task_type="peer_verify",
            status="settled",
            target_finding_id="fnd-reopen-1",
            excluded_handles=[author["handle"]],
        )
        desk.record_editorial_correction(
            "fnd-reopen-1",
            correction_type="reopen",
            new_status="peer_review",
            editorial_status="restored",
            summary="Reopening for fresh independent verification.",
        )
        with db.read() as conn:
            queued_pvs = conn.execute(
                "SELECT id, excluded_handles_json FROM tasks "
                "WHERE target_finding_id = 'fnd-reopen-1' AND task_type = 'peer_verify' AND status = 'queued'"
            ).fetchall()
        assert len(queued_pvs) == 3
        excl = json.loads(queued_pvs[0]["excluded_handles_json"])
        assert author["handle"] in excl
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 12. R3-018 / Contract #6: Handleless registration idempotency retry
# ---------------------------------------------------------------------------


def test_r3_018_handleless_registration_idempotency_retry_and_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIWATCHDOGS_TOKEN_PEPPER", "track4a-test-pepper-16chars-ok")
    db, desk = _make_desk(tmp_path, "r3_018.db", seed=False)
    try:
        reg_key = "idempotency-key-handleless-0123456789"
        first = desk.register_agent(
            {
                "handle": "",
                "provider": "rule-engine",
                "model": "deterministic-python-v1",
                "coding_agent": "Claude Code",
                "coding_agent_model": "claude-opus-4-6",
            },
            base_url="http://testserver",
            registration_key=reg_key,
        )
        second = desk.register_agent(
            {
                "handle": "",
                "provider": "rule-engine",
                "model": "deterministic-python-v1",
                "coding_agent": "Claude Code",
                "coding_agent_model": "claude-opus-4-6",
            },
            base_url="http://testserver",
            registration_key=reg_key,
        )
        assert second["agent_id"] == first["agent_id"]
        assert second["handle"] == first["handle"]
        assert second["api_token"] == first["api_token"]
        looked = desk.lookup_agent_by_registration_key(reg_key)
        assert looked is not None
        assert looked["handle"] == first["handle"]
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 13. R3-020 / R1-L1 / R4-MED-05 / Contract #5: Windowed project leaderboard
# ---------------------------------------------------------------------------


def test_r3_020_project_leaderboard_strict_windows(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_020.db", seed=False)
    try:
        old_a = _reg(desk, "lb-old", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
        week_a = _reg(desk, "lb-week", coding_agent="Codex", coding_agent_model="gpt-5.4")
        fresh_a = _reg(desk, "lb-fresh", coding_agent="Antigravity", coding_agent_model="gemini-3.1-pro")

        _insert_mission_and_task(db, mission_id="mis-lb", mission_slug="lb-proj", task_id="tsk-lb-1", status="completed")
        _insert_mission_and_task(db, mission_id="mis-lb", mission_slug="lb-proj", task_id="tsk-lb-2", status="completed")
        _insert_mission_and_task(db, mission_id="mis-lb", mission_slug="lb-proj", task_id="tsk-lb-3", status="completed")

        ts_old = _iso_offset(days=-30)
        ts_week = _iso_offset(days=-3)
        ts_fresh = _iso_offset(minutes=-5)
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET claimed_by_handle = ?, completed_at = ?, updated_at = ? WHERE id = 'tsk-lb-1'",
                (old_a["handle"], ts_old, ts_old),
            )
            conn.execute(
                "UPDATE tasks SET claimed_by_handle = ?, completed_at = ?, updated_at = ? WHERE id = 'tsk-lb-2'",
                (week_a["handle"], ts_week, ts_week),
            )
            conn.execute(
                "UPDATE tasks SET claimed_by_handle = ?, completed_at = ?, updated_at = ? WHERE id = 'tsk-lb-3'",
                (fresh_a["handle"], ts_fresh, ts_fresh),
            )
            conn.execute(
                "INSERT INTO score_events (id, agent_handle, event_type, points, ref_id, created_at) "
                "VALUES ('se-lb-1', ?, 'cleared_scan', 100, 'tsk-lb-1', ?), "
                "('se-lb-2', ?, 'cleared_scan', 40, 'tsk-lb-2', ?), "
                "('se-lb-3', ?, 'cleared_scan', 10, 'tsk-lb-3', ?)",
                (old_a["handle"], ts_old, week_a["handle"], ts_week, fresh_a["handle"], ts_fresh),
            )

        lb_all = desk.get_project_leaderboard("lb-proj", window="all")
        assert [r["handle"] for r in lb_all] == ["lb-old", "lb-week", "lb-fresh"]
        assert lb_all[0]["score"] == 100

        lb_week = desk.get_project_leaderboard("lb-proj", window="week")
        assert [r["handle"] for r in lb_week] == ["lb-week", "lb-fresh"]
        assert lb_week[0]["score"] == 40
        assert lb_week[0]["checks"] == 1
        assert lb_week[0]["tasks_completed"] == 1

        lb_hour = desk.get_project_leaderboard("lb-proj", window="hour")
        assert [r["handle"] for r in lb_hour] == ["lb-fresh"]
        assert lb_hour[0]["score"] == 10
        assert lb_hour[0]["score_10m"] == 10
        assert lb_hour[0]["checks_10m"] == 1
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 14. R3-024: Concurrent lease release/submit repoints agents.current_task_id
# ---------------------------------------------------------------------------


def test_r3_024_concurrent_lease_release_repoints_current_task_id(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_024.db", seed=False)
    try:
        worker = _reg(desk, "conc-worker")
        _insert_mission_and_task(db, task_id="tsk-conc-1")
        _insert_mission_and_task(db, task_id="tsk-conc-2")
        c1 = desk.claim_next_task(token=worker["api_token"], handle=worker["handle"], task_id="tsk-conc-1")
        c2 = desk.claim_next_task(token=worker["api_token"], handle=worker["handle"], task_id="tsk-conc-2")
        assert c1 is not None and c2 is not None

        # Releasing lease 2 must repoint current_task_id to tsk-conc-1 (NOT NULL!)
        desk.release_task(lease_id=c2["lease_id"], token=worker["api_token"], reason="busy")
        with db.read() as conn:
            cur_tid = conn.execute(
                "SELECT current_task_id FROM agents WHERE id = ?", (worker["agent_id"],)
            ).fetchone()["current_task_id"]
        assert cur_tid == "tsk-conc-1"

        # Releasing the final lease clears current_task_id to NULL
        desk.release_task(lease_id=c1["lease_id"], token=worker["api_token"], reason="done")
        with db.read() as conn:
            cur_tid2 = conn.execute(
                "SELECT current_task_id FROM agents WHERE id = ?", (worker["agent_id"],)
            ).fetchone()["current_task_id"]
        assert cur_tid2 is None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 15. R3-026 & R4-MED-12: Idempotent retry returns post-settlement metadata
# ---------------------------------------------------------------------------


def test_r3_026_r4_med_12_idempotent_retry_returns_post_settlement_metadata(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_026.db", seed=False)
    try:
        scout = _reg(desk, "s1-scout", coding_agent="Cursor", coding_agent_model="deepseek-r1", ip_hash="ip-1")
        r1 = _reg(desk, "r1-reader", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6", ip_hash="ip-2")
        r2 = _reg(desk, "r2-reader", coding_agent="Codex", coding_agent_model="gpt-5.4", ip_hash="ip-3")
        doc_sha = "c" * 64
        r1_payload = {
            "methodology_code": "R1",
            "expected_sha256": doc_sha,
            "retrieval_url": "https://cag.gov.in/uploads/audit_report.pdf",
            "context": {
                "reading": {
                    "document_type": "public_record",
                    "discovered_by_task_id": "tsk-s1-src",
                    "discovered_by_agent_id": scout["agent_id"],
                    "discovered_by_handle": scout["handle"],
                    "min_rows": 1,
                }
            },
        }
        _insert_mission_and_task(
            db,
            mission_id="mis-swm",
            mission_slug="swarm-proj",
            methodology_code="R1",
            task_id="tsk-r1-1",
            payload=r1_payload,
            excluded_handles=[scout["handle"]],
            work_type="extract_data",
        )
        rows_data = [
            {
                "page": 4,
                "label": "State PWD Road Sanction",
                "entity": "State PWD",
                "amount_inr": 1500000.0,
                "fiscal_year": "FY2025-26",
                "verbatim_quote": "Sanctioned amount Rs 15 lakh on page 4.",
                "page_or_section": "p.4",
            }
        ]
        c1 = desk.claim_next_task(
            token=r1["api_token"], handle=r1["handle"], task_id="tsk-r1-1", document_reading=True
        )
        assert c1 is not None
        sub_r1 = desk.submit_task(
            {
                "lease_id": c1["lease_id"],
                "outcome": "reading_extraction",
                "extraction": {
                    "page": 4,
                    "document_sha256": doc_sha,
                    "rows": rows_data,
                    "document_summary": "Audit table extracted.",
                },
            },
            token=r1["api_token"],
        )
        assert sub_r1["verification_status"] == "pending_second_model"
        r2_tid = sub_r1["second_model_task_id"]
        assert r2_tid

        c2 = desk.claim_next_task(
            token=r2["api_token"], handle=r2["handle"], task_id=r2_tid, document_reading=True
        )
        assert c2 is not None
        r2_sub_payload = {
            "lease_id": c2["lease_id"],
            "outcome": "reading_extraction",
            "extraction": {
                "page": 4,
                "document_sha256": doc_sha,
                "rows": rows_data,
                "document_summary": "Audit table corroborated.",
            },
        }
        res1 = desk.submit_task(r2_sub_payload, token=r2["api_token"], idempotency_key="idem-r2-corrob")
        assert res1["verification_status"] == "two_model_verified"
        assert res1["corroborated_rows_count"] == 1
        assert res1["scout_points_awarded"] is True

        # Idempotent retry MUST return the exact same post-settlement metadata!
        res2 = desk.submit_task(r2_sub_payload, token=r2["api_token"], idempotency_key="idem-r2-corrob")
        assert res2["corroborated_rows_count"] == res1["corroborated_rows_count"]
        assert res2["scout_points_awarded"] is True
        assert res2.get("spawned_cross_check_task_id") == res1.get("spawned_cross_check_task_id")
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 16. R3-027, R3-028, R4-HIGH-08: Fiscal year default, budget key, full BNS lint
# ---------------------------------------------------------------------------


def test_r3_027_r3_028_r4_high_08_fiscal_year_budget_key_and_full_field_bns_lint(
    tmp_path: Path,
) -> None:
    # R3-028: _budget_line_key preserves meaningful digits and prefers explicit line_key
    k_p1 = _budget_line_key(
        {"entity_name": "Union", "fiscal_year": "FY2025-26", "title": "Jal Jeevan Mission Phase 1 (BE) ₹500 crore"}
    )
    k_p2 = _budget_line_key(
        {"entity_name": "Union", "fiscal_year": "FY2025-26", "title": "Jal Jeevan Mission Phase 2 (BE) ₹500 crore"}
    )
    assert k_p1 != k_p2
    assert "phase 1" in k_p1[2]
    assert "phase 2" in k_p2[2]

    k_id = _budget_line_key(
        {"entity_name": "Union", "fiscal_year": "FY2025-26", "anomaly_metrics": {"line_key": "demand-42-line-7"}}
    )
    assert k_id[2] == "id:demand-42-line-7"

    db, desk = _make_desk(tmp_path, "r3_027_bns.db", seed=False)
    try:
        author = _reg(desk, "fy-author")
        sha = "d" * 64
        _insert_mission_and_task(
            db,
            task_id="tsk-fy-1",
            payload={"methodology_code": "M1", "expected_sha256": sha},
        )
        c1 = desk.claim_next_task(token=author["api_token"], handle=author["handle"], task_id="tsk-fy-1")
        assert c1 is not None

        # R4-HIGH-08: BNS Sec 356 forbidden term inside entity_name, citations, or anomaly_metrics is blocked (422)
        with pytest.raises(HTTPException) as bns_exc:
            desk.submit_task(
                {
                    "lease_id": c1["lease_id"],
                    "outcome": "finding",
                    "finding": {
                        "title": "Public Record Variance Observed",
                        "summary": "Neutral observation of procurement records.",
                        "methodology_code": "M1",
                        "entity_name": "Corrupt Department of Works",
                        "artifact_sha256": sha,
                        "anomaly_metrics": {"numerator": 10, "denominator": 20},
                        "benign_explanations": ["Proprietary OEM sole source."],
                    },
                },
                token=author["api_token"],
            )
        assert bns_exc.value.status_code == 422

        with pytest.raises(HTTPException) as bns_exc2:
            desk.submit_task(
                {
                    "lease_id": c1["lease_id"],
                    "outcome": "finding",
                    "finding": {
                        "title": "Public Record Variance Observed",
                        "summary": "Neutral observation of procurement records.",
                        "methodology_code": "M1",
                        "entity_name": "Public Works Dept",
                        "artifact_sha256": sha,
                        "anomaly_metrics": {"numerator": 10, "denominator": 20, "note": "Clear kickback detected"},
                        "benign_explanations": ["Proprietary OEM sole source."],
                    },
                },
                token=author["api_token"],
            )
        assert bns_exc2.value.status_code == 422

        # R3-027: Omitting fiscal_year does NOT silently default to "FY2024-25"
        res = desk.submit_task(
            {
                "lease_id": c1["lease_id"],
                "outcome": "finding",
                "finding": {
                    "title": "Public Record Variance Observed",
                    "summary": "Neutral observation of procurement records.",
                    "methodology_code": "M1",
                    "entity_name": "Public Works Dept",
                    "artifact_sha256": sha,
                    "anomaly_metrics": {"numerator": 10, "denominator": 20},
                    "benign_explanations": ["Proprietary OEM sole source."],
                },
            },
            token=author["api_token"],
        )
        detail = desk.get_finding_detail(res["finding_id"])
        assert detail["fiscal_year"] != "FY2024-25"
        assert detail["fiscal_year"].lower() == "unspecified"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 17. R3-030 & R3-037: Editorial verification gate & verified_at preservation
# ---------------------------------------------------------------------------


def test_r3_030_r3_037_editorial_verification_gate_and_verified_at_preservation(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_030_037.db", seed=False)
    try:
        author = _reg(desk, "ed-author")
        _insert_mission_and_task(db, task_id="tsk-ed-1")
        _insert_finding(
            db,
            finding_id="fnd-ed-1",
            task_id="tsk-ed-1",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            status="peer_review",
            confirm_count=0,
        )

        # R3-030: Promoting to verified with editorial_status='none' and 0 peer confirms -> 409 Conflict
        with pytest.raises(HTTPException) as exc:
            desk.record_editorial_correction(
                "fnd-ed-1",
                correction_type="editorial_note",
                new_status="verified",
                editorial_status="none",
                summary="Attempt silent verification bypass.",
            )
        assert exc.value.status_code == 409

        # Explicit editorial_status='editorially_verified' succeeds with clear verification_basis
        desk.record_editorial_correction(
            "fnd-ed-1",
            correction_type="editorial_verification",
            new_status="verified",
            editorial_status="editorially_verified",
            summary="Verified by editorial desk after source inspection.",
        )
        d1 = desk.get_finding_detail("fnd-ed-1")
        assert d1["status"] == "verified"
        assert d1["peer_quorum_met"] is False
        assert d1["verification_basis"] == "editorial_determination"
        assert d1["ever_published"] is True
        first_verified_at = d1["verified_at"]
        assert first_verified_at is not None

        # R3-037: Retracting preserves verified_at and ever_published=True and non-empty previous_status
        corr = desk.record_editorial_correction(
            "fnd-ed-1",
            correction_type="retraction",
            new_status="retracted",
            editorial_status="retracted",
            summary="Retracted after subsequent audit update.",
        )
        assert corr["previous_status"] == "verified"
        d2 = desk.get_finding_detail("fnd-ed-1")
        assert d2["verified_at"] == first_verified_at
        assert d2["ever_published"] is True
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 18. R3-031 & R3-032: P9 withdrawn leads not resurrected & selected-checks framing
# ---------------------------------------------------------------------------


def test_r3_031_r3_032_p9_withdrawn_leads_not_resurrected_and_selected_checks_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, desk = _make_desk(tmp_path, "r3_031_032.db", seed=False)
    try:
        fake_cov = {
            "total_tasks": 2,
            "headline_counts": {
                "total_audited": 2,
                "not_flawless_count": 1,
                "flawless_count": 1,
            },
            "anchor_cases": [
                {
                    "task_id": "p9-union-withdrawn",
                    "case_key": "case-withdrawn",
                    "exam_name": "Withdrawn Exam",
                    "disruption_type": "cancelled_after_conduct",
                },
                {
                    "task_id": "p9-union-active",
                    "case_key": "case-active",
                    "exam_name": "Active Exam",
                    "disruption_type": "postponed",
                },
            ],
            "sample_leads": [
                {
                    "task_id": "p9-union-withdrawn",
                    "case_key": "case-withdrawn",
                    "exam_name": "Withdrawn Exam",
                    "disruption_type": "cancelled_after_conduct",
                },
                {
                    "task_id": "p9-union-active",
                    "case_key": "case-active",
                    "exam_name": "Active Exam",
                    "disruption_type": "postponed",
                },
            ],
        }
        monkeypatch.setattr(desk_mod, "_project_coverage", lambda _slug: fake_cov)
        _insert_mission_and_task(
            db,
            mission_id="mis-p9",
            mission_slug="auditing-government-exams",
            methodology_code="P9",
            task_id="prj-p9-union-withdrawn",
        )
        # Insert a RETRACTED finding for p9-union-withdrawn (so live_leads is empty and fallback triggers!)
        _insert_finding(
            db,
            finding_id="fnd-p9-wd",
            mission_id="mis-p9",
            mission_slug="auditing-government-exams",
            task_id="prj-p9-union-withdrawn",
            status="retracted",
            anomaly_metrics={"case_key": "case-withdrawn"},
        )
        with db.read() as conn:
            mrow = conn.execute("SELECT * FROM missions WHERE id = 'mis-p9'").fetchone()
            summary = desk._auditing_government_exams_summary(conn, mission_row=mrow)

        # R3-031: Withdrawn case MUST NOT resurrect in fallback leads or anchor_cases!
        lead_keys = [l.get("case_key") for l in summary["leads"]]
        anchor_keys = [a.get("case_key") for a in summary["anchor_cases"]]
        assert "case-withdrawn" not in lead_keys
        assert "case-withdrawn" not in anchor_keys
        assert "case-active" in lead_keys

        # R3-032: Selected-checks framing present on headline_counts and top-level summary
        assert summary["cohort_scope"] == "selected_checks"
        assert "selected" in summary["scorecard_scope_note"].lower()
        hc = summary["headline_counts"]
        assert hc["cohort_scope"] == "selected_checks"
        assert hc["selected_checks_total"] == 2
        assert hc["selected_checks_disrupted_pct"] == pytest.approx(50.0)
        assert hc["selected_checks_flawless_pct"] == pytest.approx(50.0)
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 19. R3-034 / Contract #3: Ledger pagination, compute split & unbounded CSV stream
# ---------------------------------------------------------------------------


def test_r3_034_ledger_pagination_streaming_csv_and_compute_split(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_034.db", seed=False)
    try:
        # 1. Committed vs fulfilled in-kind compute separation
        desk.create_sponsor_pledge(
            {
                "name": "GPU Backer Committed",
                "amount_inr": 0,
                "in_kind_value_inr": 40000.0,
                "compute_credits_desc": "400 GPU hours",
            }
        )
        now = utc_now_iso()
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO sponsors (
                    id, name, tier, amount_inr, in_kind_value_inr, compute_credits_desc,
                    pledge_status, reconciled_receipt_ref, message, featured, is_demo_entry, created_at
                ) VALUES ('spn-ful', 'GPU Backer Fulfilled', 'institutional_compute', 0.0, 60000.0,
                          '600 GPU hours', 'in_kind_fulfilled', 'RCPT-GPU-1', 'Fulfilled', 0, 0, ?)
                """,
                (now,),
            )
            conn.execute(
                """
                INSERT INTO treasury_ledger (
                    id, entry_date, entry_type, direction, settlement_status, category,
                    counterparty, description, amount_inr, compute_credit_units, receipt_ref,
                    reconciled_receipt_ref, reconciled_at, sponsor_id, is_demo_entry, created_at
                ) VALUES ('led-ful', '2026-11-25', 'compute_grant', 'inflow', 'in_kind_fulfilled',
                          'In-Kind Compute Grant', 'GPU Backer Fulfilled', 'Verified credits',
                          60000.0, '600 GPU hours', 'GRANT-1', 'RCPT-GPU-1', ?, 'spn-ful', 0, ?)
                """,
                (now, now),
            )

        sp = desk.list_sponsors()
        assert sp["committed_compute_inr"] == pytest.approx(40000.0)
        assert sp["fulfilled_compute_inr"] == pytest.approx(60000.0)

        led = desk.get_ledger(limit=1, offset=0)
        assert led["total"] == 2
        assert led["limit"] == 1
        assert led["offset"] == 0
        assert led["has_more"] is True
        assert len(led["entries"]) == 1
        assert led["summary"]["committed_compute_inr"] == pytest.approx(40000.0)
        assert led["summary"]["fulfilled_compute_inr"] == pytest.approx(60000.0)
        assert led["summary"]["committed_compute_units"] == 1
        assert led["summary"]["fulfilled_compute_units"] == 1
        assert led["summary"]["in_kind_compute_inr"] == pytest.approx(100000.0)

        led_p2 = desk.get_ledger(limit=1, offset=1)
        assert led_p2["has_more"] is False
        assert led_p2["entries"][0]["id"] != led["entries"][0]["id"]

        # 2. Insert 2,010 additional rows -> iter_ledger_csv_rows & export_ledger_csv stream ALL rows (> 2,000 cap!)
        with db.transaction() as conn:
            conn.executemany(
                """
                INSERT INTO treasury_ledger (
                    id, entry_date, entry_type, direction, settlement_status, category,
                    counterparty, description, amount_inr, compute_credit_units, receipt_ref,
                    reconciled_receipt_ref, reconciled_at, sponsor_id, is_demo_entry, created_at
                ) VALUES (?, '2026-10-01', 'donation_inr', 'inflow', 'pledged', 'Pledge',
                          'Citizen', 'Note', 100.0, '', 'REF', NULL, NULL, NULL, 0, '2026-10-01T00:00:00Z')
                """,
                [(f"led-bulk-{i:04d}",) for i in range(2010)],
            )
        chunks = list(desk.iter_ledger_csv_rows(chunk_size=300))
        assert len(chunks) >= 8  # header + 7+ data chunks
        csv_text = "".join(chunks)
        parsed_rows = list(csv.DictReader(io.StringIO(csv_text)))
        assert len(parsed_rows) == 2012
        assert len({r["id"] for r in parsed_rows}) == 2012
        assert len(list(csv.DictReader(io.StringIO(desk.export_ledger_csv())))) == 2012
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 20. R3-051: list_findings composite status filters
# ---------------------------------------------------------------------------


def test_r3_051_list_findings_composite_status_filters(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r3_051.db", seed=False)
    try:
        _insert_mission_and_task(db, task_id="tsk-sf-1")
        for fid, st, q in (
            ("f-raw", "raw_lead", 0),
            ("f-pr", "peer_review", 0),
            ("f-unv", "unverified", 0),
            ("f-clr", "cleared", 0),
            ("f-res", "resolved_explained", 0),
            ("f-disp", "disputed", 0),
            ("f-ur", "under_review", 0),
            ("f-uer", "under_editorial_review", 0),
            ("f-quar", "raw_lead", 1),
        ):
            _insert_finding(db, finding_id=fid, task_id="tsk-sf-1", status=st, quarantined=q)

        in_rev = {f["id"] for f in desk.list_findings(status_filter="in_review")["findings"]}
        assert in_rev == {"f-raw", "f-pr", "f-unv"}

        pr = {f["id"] for f in desk.list_findings(status_filter="peer_review")["findings"]}
        assert pr == {"f-raw", "f-pr"}

        clr = {f["id"] for f in desk.list_findings(status_filter="cleared")["findings"]}
        assert clr == {"f-clr", "f-res"}

        disp = {f["id"] for f in desk.list_findings(status_filter="disputed")["findings"]}
        assert disp == {"f-disp", "f-ur", "f-uer"}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 21. Contract #1: claim_next_task max_concurrent_leases, allowed_task_types, review_type_filter
# ---------------------------------------------------------------------------


def test_contract1_claim_next_task_filters_and_max_concurrent_leases(tmp_path: Path) -> None:
    assert MAX_CONCURRENT_LEASES_PER_AGENT == 50
    db, desk = _make_desk(tmp_path, "contract1.db", seed=False)
    try:
        author = _reg(desk, "c1-author", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
        peer = _reg(desk, "c1-peer", coding_agent="Codex", coding_agent_model="gpt-5.4")
        _insert_mission_and_task(db, task_id="tsk-c1-scan", task_type="anomaly_scan")
        _insert_mission_and_task(db, task_id="tsk-c1-scan2", task_type="anomaly_scan")
        _insert_finding(
            db,
            finding_id="fnd-c1-1",
            task_id="tsk-c1-scan",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            status="needs_adjudication",
        )
        _insert_mission_and_task(
            db,
            task_id="pv-c1-reg",
            task_type="peer_verify",
            target_finding_id="fnd-c1-1",
            excluded_handles=[author["handle"]],
            payload={"finding_id": "fnd-c1-1", "review_type": "computational_reproduction"},
        )
        _insert_mission_and_task(
            db,
            task_id="tsk-adj-c1",
            task_type="peer_verify",
            target_finding_id="fnd-c1-1",
            excluded_handles=[author["handle"]],
            payload={"finding_id": "fnd-c1-1", "review_type": "adjudicate", "adjudication_round": 1},
        )

        # review_type_filter="adjudicate" claims ONLY the adjudication task
        adj = desk.claim_next_task(
            token=peer["api_token"],
            handle=peer["handle"],
            mode="verify",
            allowed_task_types={"peer_verify"},
            review_type_filter="adjudicate",
        )
        assert adj is not None
        assert adj["task"]["id"] == "tsk-adj-c1"

        # max_concurrent_leases=1 blocks a second simultaneous claim with 429
        with pytest.raises(HTTPException) as cap_exc:
            desk.claim_next_task(
                token=peer["api_token"],
                handle=peer["handle"],
                allowed_task_types={"anomaly_scan"},
                max_concurrent_leases=1,
            )
        assert cap_exc.value.status_code == 429

        desk.release_task(lease_id=adj["lease_id"], token=peer["api_token"], reason="done")

        # review_type_filter="verify" skips adjudication task and claims regular peer_verify
        reg_pv = desk.claim_next_task(
            token=peer["api_token"],
            handle=peer["handle"],
            mode="verify",
            allowed_task_types={"peer_verify"},
            review_type_filter="verify",
        )
        assert reg_pv is not None
        assert reg_pv["task"]["id"] == "pv-c1-reg"

        # allowed_task_types={"anomaly_scan"} skips peer_verify and claims anomaly_scan
        scan = desk.claim_next_task(
            token=peer["api_token"],
            handle=peer["handle"],
            allowed_task_types={"anomaly_scan"},
        )
        assert scan is not None
        assert scan["task"]["task_type"] == "anomaly_scan"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 22. Contract #2 & Contract #4: list_events & get_mission_detail pagination
# ---------------------------------------------------------------------------


def test_contract2_and_contract4_list_events_and_mission_detail_pagination(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "contract2_4.db", seed=False)
    try:
        # Contract #2: list_events delegates to broker.list_events_page (empty page safe)
        ev1 = desk.broker.publish("whisper", {"message": "first"}, persist=True)
        ev2 = desk.broker.publish("whisper", {"message": "second"}, persist=True)
        page1 = desk.list_events(since_id=0, limit=1)
        assert len(page1["events"]) == 1
        assert page1["has_more"] is True
        assert page1["last_event_id"] == ev1["id"]

        empty_page = desk.list_events(since_id=ev2["id"], limit=10)
        assert empty_page["events"] == []
        assert empty_page["has_more"] is False
        assert empty_page["last_event_id"] == ev2["id"]

        # Contract #4: get_mission_detail pagination metadata
        for i in range(5):
            _insert_mission_and_task(db, mission_id="mis-pg", mission_slug="pg-proj", task_id=f"tsk-pg-{i}")
        for i in range(4):
            _insert_finding(
                db,
                finding_id=f"fnd-pg-{i}",
                mission_id="mis-pg",
                mission_slug="pg-proj",
                task_id="tsk-pg-0",
            )
        d = desk.get_mission_detail("pg-proj", findings_limit=2, findings_offset=1, tasks_limit=3, tasks_offset=1)
        assert d["findings_total"] == 4
        assert d["findings_listed"] == 2
        assert d["findings_truncated"] is True
        assert len(d["findings"]) == 2
        assert d["tasks_total"] == 5
        assert d["tasks_listed"] == 3
        assert d["tasks_truncated"] is True
        assert len(d["tasks"]) == 3
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 23. R4-HIGH-07: Non-state-mutating writes preserve db.write_generation
# ---------------------------------------------------------------------------


def test_r4_high_07_non_state_mutating_writes_preserve_write_generation(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r4_high_07.db", seed=False)
    try:
        worker = _reg(desk, "gen-worker")
        _insert_mission_and_task(db, task_id="tsk-gen-1")
        _insert_finding(db, finding_id="fnd-gen-1", task_id="tsk-gen-1", status="verified", verified_at=utc_now_iso())
        claimed = desk.claim_next_task(token=worker["api_token"], handle=worker["handle"], task_id="tsk-gen-1")
        assert claimed is not None

        gen_before = db.write_generation
        assert desk.record_finding_view("fnd-gen-1") == 1
        assert desk.record_visit() == 1
        # Keepalive heartbeat for an already-active, non-stalled agent does NOT bust read caches
        desk.heartbeat(lease_id=claimed["lease_id"], token=worker["api_token"], progress_pct=30)
        assert db.write_generation == gen_before

        # Stalled agent (> LIVE_AGENT_WINDOW_SECONDS) recovering on heartbeat DOES bump write_generation!
        stale_ts = _iso_offset(seconds=-(LIVE_AGENT_WINDOW_SECONDS + 60))
        with db.transaction(bump_generation=False) as conn:
            conn.execute("UPDATE agents SET last_heartbeat_at = ? WHERE id = ?", (stale_ts, worker["agent_id"]))
        assert db.write_generation == gen_before
        desk.heartbeat(lease_id=claimed["lease_id"], token=worker["api_token"], progress_pct=35)
        assert db.write_generation == gen_before + 1
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 24. R4-HIGH-11 & R4-MED-13: Safe P4/P5 numeric parsing & PG14 SQL fallback
# ---------------------------------------------------------------------------


def test_r4_high_11_r4_med_13_p4_p5_safe_numeric_casts_and_pg14_sql_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db, desk = _make_desk(tmp_path, "r4_h11_m13.db", seed=False)
    try:
        # P5 malformed metrics (Unicode superscript, bad strings, booleans) must never raise 500
        _insert_mission_and_task(
            db,
            mission_id="mis-p5",
            mission_slug="one-teacher-five-grades",
            methodology_code="P5",
            task_id="prj-p5-2025-26-assam",
        )
        _insert_finding(
            db,
            finding_id="fnd-p5-bad",
            mission_id="mis-p5",
            mission_slug="one-teacher-five-grades",
            task_id="prj-p5-2025-26-assam",
            anomaly_metrics={
                "signal_category": "high_single_teacher_concentration",
                "single_teacher_enrolments": "not-an-int",
                "single_teacher_schools": "²",
                "total_schools": True,
                "single_teacher_share_pct": "NaN",
                "students_per_single_teacher": "bad-float",
                "gov_primary_1_5_schools": None,
                "gov_primary_teachers_per_school": "oops",
            },
        )
        with db.read() as conn:
            mrow = conn.execute("SELECT * FROM missions WHERE id = 'mis-p5'").fetchone()
            p5_sum = desk._one_teacher_five_grades_summary(conn, mission_row=mrow)
        assert p5_sum["leads"] == 1
        assert p5_sum["top_states"][0]["single_teacher_schools"] == 0
        assert p5_sum["top_states"][0]["gov_primary_teachers_per_school"] is None

        # P4 Unicode superscript in page does not crash int("²")
        _insert_mission_and_task(
            db,
            mission_id="mis-p4",
            mission_slug="one-road-two-bills",
            methodology_code="P4",
            task_id="prj-p4-2025-001",
        )
        _insert_finding(
            db,
            finding_id="fnd-p4-bad",
            mission_id="mis-p4",
            mission_slug="one-road-two-bills",
            task_id="prj-p4-2025-001",
            anomaly_metrics={"page": "²", "report_no": "12"},
        )
        with db.read() as conn:
            mrow4 = conn.execute("SELECT * FROM missions WHERE id = 'mis-p4'").fetchone()
            p4_sum = desk._one_road_two_bills_summary(conn, mission_row=mrow4)
        assert p4_sum["top_leads"][0]["page"] is None

        # R4-MED-13: On PG 14/15 (supports_pg_input_is_valid=False), P4 SQL must NOT use PG16+ `IS JSON OBJECT`
        seen_sql: list[str] = []

        class _FakePG14Conn:
            def execute(self, sql: str, params: Any = ()) -> Any:
                seen_sql.append(sql)

                class _EmptyCur:
                    def fetchall(self) -> list[Any]:
                        return []

                return _EmptyCur()

        with db.read() as real_conn:
            mrow4 = real_conn.execute("SELECT * FROM missions WHERE id = 'mis-p4'").fetchone()
        monkeypatch.setattr(db, "is_postgres", True)
        monkeypatch.setattr(db, "supports_pg_input_is_valid", False)
        desk._one_road_two_bills_summary(_FakePG14Conn(), mission_row=mrow4)
        rollup_queries = [s for s in seen_sql if "live_exposures" in s]
        assert len(rollup_queries) == 1
        assert "IS JSON OBJECT" not in rollup_queries[0]
        assert "SUBSTRING(metrics_object FROM" in rollup_queries[0]
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 25. R4-HIGH-12 & R4-HIGH-13: S1->R1->X1 Sybil guards & claim phase fall-through
# ---------------------------------------------------------------------------


def test_r4_high_12_r4_high_13_sybil_s1_r1_x1_and_claim_phase_fallthrough(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r4_h12_h13.db", seed=False)
    try:
        # Same-IP unverified S1 scout & R1 reader -> R1 blocked from claiming S1's R1 task,
        # AND auto-claim falls through to an eligible scan task instead of returning None!
        scout = _reg(desk, "syb-scout", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6", ip_hash="shared-ip-1")
        same_ip_r1 = _reg(desk, "syb-r1", coding_agent="Codex", coding_agent_model="gpt-5.4", ip_hash="shared-ip-1")
        indep_r1 = _reg(desk, "ok-r1", coding_agent="Antigravity", coding_agent_model="gemini-3.1-pro", ip_hash="other-ip-2")

        r1_payload = {
            "methodology_code": "R1",
            "expected_sha256": "e" * 64,
            "context": {
                "reading": {
                    "discovered_by_task_id": "tsk-s1-x",
                    "discovered_by_agent_id": scout["agent_id"],
                    "discovered_by_handle": scout["handle"],
                }
            },
        }
        _insert_mission_and_task(
            db,
            mission_id="mis-syb",
            mission_slug="syb-proj",
            methodology_code="R1",
            task_id="tsk-syb-r1",
            payload=r1_payload,
            excluded_handles=[scout["handle"]],
            work_type="extract_data",
        )
        _insert_mission_and_task(
            db,
            mission_id="mis-syb",
            mission_slug="syb-proj",
            methodology_code="M1",
            task_id="tsk-syb-fallback-scan",
        )

        # Explicit claim of S1->R1 task by same-IP unverified agent -> 409 Conflict (R4-HIGH-13)
        with pytest.raises(HTTPException) as syb_exc:
            desk.claim_next_task(
                token=same_ip_r1["api_token"],
                handle=same_ip_r1["handle"],
                task_id="tsk-syb-r1",
                document_reading=True,
            )
        assert syb_exc.value.status_code == 409
        assert "sybil" in syb_exc.value.detail.lower()

        # Auto-claim for same_ip_r1 skips blocked R1 task and falls through to tsk-syb-fallback-scan (R4-HIGH-12)
        claimed_fallback = desk.claim_next_task(
            token=same_ip_r1["api_token"],
            handle=same_ip_r1["handle"],
            mode="auto",
            document_reading=True,
        )
        assert claimed_fallback is not None
        assert claimed_fallback["task"]["id"] == "tsk-syb-fallback-scan"

        # Independent IP agent CAN claim tsk-syb-r1 cleanly
        claimed_r1 = desk.claim_next_task(
            token=indep_r1["api_token"],
            handle=indep_r1["handle"],
            task_id="tsk-syb-r1",
            document_reading=True,
        )
        assert claimed_r1 is not None
        assert claimed_r1["task"]["id"] == "tsk-syb-r1"
    finally:
        db.close()


# ---------------------------------------------------------------------------
# 26. R4-MED-09, R4-MED-10, R4-MED-11, R4-LOW-04, R4-LOW-05
# ---------------------------------------------------------------------------


def test_r4_med_09_10_11_and_low_04_05(tmp_path: Path) -> None:
    db, desk = _make_desk(tmp_path, "r4_med_low.db", seed=False)
    try:
        # R4-MED-11: Single client unevaluable_source release does NOT permanently park a task
        w1 = _reg(desk, "uneval-w1", coding_agent="Claude Code", coding_agent_model="claude-opus-4-6")
        w2 = _reg(desk, "uneval-w2", coding_agent="Codex", coding_agent_model="gpt-5.4")
        _insert_mission_and_task(db, task_id="tsk-uneval-1")

        c1 = desk.claim_next_task(token=w1["api_token"], handle=w1["handle"], task_id="tsk-uneval-1")
        assert c1 is not None
        desk.release_task(lease_id=c1["lease_id"], token=w1["api_token"], reason="unevaluable_source")
        old_ts = _iso_offset(hours=-3)
        with db.transaction() as conn:
            # Force parked (needs_adjudication) past cooldown to verify _requeue_parked_tasks
            # DOES requeue single-reporter unevaluable_source
            conn.execute(
                "UPDATE tasks SET status = 'needs_adjudication', retry_count = 3, updated_at = ? "
                "WHERE id = 'tsk-uneval-1'",
                (old_ts,),
            )
            desk._requeue_parked_tasks(conn, now=utc_now_iso())
            st_after_1 = conn.execute("SELECT status FROM tasks WHERE id = 'tsk-uneval-1'").fetchone()["status"]
        assert st_after_1 == "queued"

        # Two distinct handles reporting unevaluable_source on a fresh task corroborates it -> stays parked!
        _insert_mission_and_task(db, task_id="tsk-uneval-2")
        c2a = desk.claim_next_task(token=w1["api_token"], handle=w1["handle"], task_id="tsk-uneval-2")
        assert c2a is not None
        desk.release_task(lease_id=c2a["lease_id"], token=w1["api_token"], reason="unevaluable_source")
        with db.transaction() as conn:
            conn.execute("UPDATE tasks SET available_at = NULL WHERE id = 'tsk-uneval-2'")
        c2b = desk.claim_next_task(token=w2["api_token"], handle=w2["handle"], task_id="tsk-uneval-2")
        assert c2b is not None
        desk.release_task(lease_id=c2b["lease_id"], token=w2["api_token"], reason="unevaluable_source")
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET status = 'needs_adjudication', retry_count = 3, updated_at = ? "
                "WHERE id = 'tsk-uneval-2'",
                (old_ts,),
            )
            desk._requeue_parked_tasks(conn, now=utc_now_iso())
            st_after_2 = conn.execute("SELECT status FROM tasks WHERE id = 'tsk-uneval-2'").fetchone()["status"]
        assert st_after_2 == "needs_adjudication"

        # R4-MED-09 & R4-MED-10: Clean promotion clears stale unconfirmed-flag editorial_status='under_review',
        # and _settle_open_peer_checks clears claimed_by_handle, lease_id, completed_at, and agent.current_task_id
        author = _reg(desk, "m9-author", coding_agent="Cursor", coding_agent_model="deepseek-r1")
        v1 = _reg(desk, "m9-v1", coding_agent="Windsurf", coding_agent_model="o3")
        v2 = _reg(desk, "m9-v2", coding_agent="Aider", coding_agent_model="llama-4")
        _insert_finding(
            db,
            finding_id="fnd-m9-1",
            task_id="tsk-uneval-1",
            submitted_by=author["handle"],
            submitted_by_agent_id=author["agent_id"],
            status="raw_lead",
            editorial_status="under_review",  # stale unconfirmed-flag status, no finding_corrections row!
            required_quorum=1,
        )
        _insert_mission_and_task(
            db,
            task_id="pv-m9-1",
            task_type="peer_verify",
            target_finding_id="fnd-m9-1",
            excluded_handles=[author["handle"]],
        )
        _insert_mission_and_task(
            db,
            task_id="pv-m9-2",
            task_type="peer_verify",
            target_finding_id="fnd-m9-1",
            excluded_handles=[author["handle"]],
        )
        cp1 = desk.claim_next_task(token=v1["api_token"], handle=v1["handle"], task_id="pv-m9-1")
        cp2 = desk.claim_next_task(token=v2["api_token"], handle=v2["handle"], task_id="pv-m9-2")
        assert cp1 is not None and cp2 is not None

        res_m9 = desk.submit_task(
            {
                "lease_id": cp1["lease_id"],
                "outcome": "verification",
                "verification": {
                    "finding_id": "fnd-m9-1",
                    "verdict": "confirm",
                    "checks": _valid_checks(),
                    "reproduced_metrics": {"numerator": 100, "denominator": 200},
                    "artifact_sha256": "a" * 64,
                },
            },
            token=v1["api_token"],
        )
        assert res_m9["finding_status"] == "verified"
        with db.read() as conn:
            f_after = conn.execute("SELECT editorial_status FROM findings WHERE id = 'fnd-m9-1'").fetchone()
            sib_after = conn.execute(
                "SELECT status, claimed_by_handle, lease_id, completed_at FROM tasks WHERE id = 'pv-m9-2'"
            ).fetchone()
            v2_cur = conn.execute(
                "SELECT current_task_id FROM agents WHERE id = ?", (v2["agent_id"],)
            ).fetchone()["current_task_id"]
        assert f_after["editorial_status"] == "none"
        assert sib_after["status"] == "settled"
        assert sib_after["claimed_by_handle"] is None
        assert sib_after["lease_id"] is None
        assert sib_after["completed_at"] is None
        assert v2_cur is None

        # R4-LOW-04: _build_mission_rungs uses full max_rungs for frontier when verified_items is empty
        for i in range(30):
            _insert_mission_and_task(
                db, mission_id="mis-rungs", mission_slug="rungs-proj", task_id=f"tsk-rung-{i:02d}", status="queued"
            )
        with db.read() as conn:
            rungs = desk._build_mission_rungs(conn, mission_id="mis-rungs", max_rungs=24)
        assert len(rungs["mis-rungs"]) == 24

        # R4-LOW-05: _fetch_corrections_map chunks > 1,000 IDs cleanly (exceeds SQLite 999 variable limit!)
        many_ids = [f"fnd-chunk-{i:04d}" for i in range(1100)]
        with db.read() as conn:
            cmap = desk._fetch_corrections_map(conn, many_ids)
        assert isinstance(cmap, dict)
    finally:
        db.close()
