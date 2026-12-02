"""Quorum / reviewer-independence invariants (Q1-Q5). Exhaustive enumeration over equality patterns."""

from __future__ import annotations

import itertools
import json

import pytest

from aiwatchdogs.core.coding_agents import normalize_coding_agent, normalize_coding_agent_model
from aiwatchdogs.hub.quorum import check_pairwise_verifier_independence, evaluate_pairwise_quorum, norm_attr

PASS = json.dumps({k: "pass" for k in ("bytes_digest", "deterministic_reproduction", "metric_tolerance", "neutrality_privacy")})


def _loads(raw, default):
    return json.loads(raw) if raw else default


def _patterns(n: int = 4, allow_empty: bool = True) -> list[tuple[int, ...]]:
    """Every equality pattern of n participants: 0 = empty value, k>0 = k-th distinct label (first-occurrence order)."""
    out = set()
    for raw in itertools.product(range(0 if allow_empty else 1, n + 1), repeat=n):
        mapping: dict[int, int] = {}
        canon = []
        for v in raw:
            if v == 0:
                canon.append(0)
            else:
                mapping.setdefault(v, len(mapping) + 1)
                canon.append(mapping[v])
        out.add(tuple(canon))
    return sorted(out)


def _render(prefix: str, pattern: tuple[int, ...]) -> list[str]:
    # Different case/whitespace per participant: equality must be decided after norm_attr.
    variants = (str.lower, str.upper, lambda s: f"  {s} ", str.title)
    return ["" if lab == 0 else variants[i](f"{prefix}{lab}") for i, lab in enumerate(pattern)]


def _vote(h, har, mod):
    return {"contributor_id": h, "verdict": "confirm", "checks_json": PASS,
            "reproduced_metrics_json": '{"x": 1}', "coding_agent": har, "coding_agent_model": mod}


def _guard_and_tally(hs, hars, mods):
    admitted: list[int] = []
    guard_bits = []
    for k in (1, 2, 3):
        err = check_pairwise_verifier_independence(
            finding_id="f", candidate_handle=hs[k], candidate_harness=hars[k], candidate_model=mods[k],
            author_handle=hs[0], author_harness=hars[0], author_model=mods[0],
            existing_participants=[("peer_verification", hs[j], hars[j], mods[j]) for j in admitted])
        guard_bits.append(err is None)
        if err is None:
            admitted.append(k)
    tally_bits, prev = [], 0
    for k in (1, 2, 3):
        q = evaluate_pairwise_quorum(author_handle=hs[0], author_harness=hars[0], author_model=mods[0],
                                     votes=[_vote(hs[j], hars[j], mods[j]) for j in range(1, k + 1)],
                                     loads_json_fn=_loads)["qualified_confirms"]
        tally_bits.append(q > prev)
        prev = q
    return guard_bits, tally_bits


def _weakly_independent(vals: list[str], counted: list[int]) -> bool:
    """Code's intended semantics: non-empty values pairwise distinct; empty allowed only before any declaration."""
    seen: set[str] = set()
    for idx in [0, *counted]:
        v = norm_attr(vals[idx])
        if v:
            if v in seen:
                return False
            seen.add(v)
        elif seen and idx != 0:
            return False
    return True


def test_Q1_Q2_guard_matches_tally_and_weak_independence_exhaustive() -> None:
    """Proved by exhaustive enumeration: 15 handle x 52 harness x 52 model equality patterns (40,560 cases).

    Both functions use attributes only through norm_attr equality and emptiness, so every concrete
    assignment is equivalent to one of these patterns."""
    handle_p = _patterns(allow_empty=False)
    attr_p = _patterns()
    assert (len(handle_p), len(attr_p)) == (15, 52)
    for hp, hap, mp in itertools.product(handle_p, attr_p, attr_p):
        hs, hars, mods = _render("agent", hp), _render("harness", hap), _render("model", mp)
        guard, tally = _guard_and_tally(hs, hars, mods)
        assert guard == tally, (hp, hap, mp, guard, tally)
        counted = [k for k, ok in zip((1, 2, 3), tally) if ok]
        hn = [norm_attr(hs[i]) for i in [0, *counted]]
        assert len(set(hn)) == len(hn)
        assert _weakly_independent(hars, counted) and _weakly_independent(mods, counted), (hp, hap, mp)


def test_Q3_strict_readme_rule_all_four_pairwise_distinct(monkeypatch: pytest.MonkeyPatch) -> None:
    """Q3: Under strict/production/Postgres attribution enforcement, unattributed participants cannot reach quorum."""
    hs = ["author", "r1", "r2", "r3"]
    votes = [_vote(h, "", "") for h in hs[1:]]

    # 1. Explicit strict mode (require_attribution=True)
    q_strict = evaluate_pairwise_quorum(
        author_handle=hs[0],
        author_harness="",
        author_model="",
        votes=votes,
        loads_json_fn=_loads,
        require_attribution=True,
    )
    assert q_strict["qualified_confirms"] < 3
    assert q_strict["qualified_confirms"] == 0

    # 2. Production / Postgres default fail-closed mode (no explicit kwarg required)
    monkeypatch.delenv("AIWATCHDOGS_REQUIRE_ATTRIBUTION", raising=False)
    monkeypatch.delenv("AIWATCHDOGS_ENV", raising=False)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db.example.com/hub")
    q_pg = evaluate_pairwise_quorum(
        author_handle=hs[0],
        author_harness="",
        author_model="",
        votes=votes,
        loads_json_fn=_loads,
    )
    assert q_pg["qualified_confirms"] < 3
    assert q_pg["qualified_confirms"] == 0

    # 3. Guard agrees with tally in strict mode
    assert (
        check_pairwise_verifier_independence(
            finding_id="f",
            candidate_handle=hs[1],
            candidate_harness="",
            candidate_model="",
            author_handle=hs[0],
            author_harness="",
            author_model="",
            require_attribution=True,
        )
        is not None
    )


@pytest.mark.parametrize("a,b", [("Claude Code", "Claude_Code"), ("Claude Code", "claude-code!"),
                                 ("Gemini CLI", "gemini"), ("Codex", "codex-cli")])
def test_Q4_harness_canonicalisation(a: str, b: str) -> None:
    assert norm_attr(normalize_coding_agent(a)) == norm_attr(normalize_coding_agent(b))


def test_Q4b_model_canonicalisation() -> None:
    assert norm_attr(normalize_coding_agent_model("claude-opus-4-5")) == norm_attr(normalize_coding_agent_model("claude_opus_4_5"))


def _consensus(q: int, d: int) -> float:
    return round(q / (q + d), 3) if q + d else 0.0


def test_Q5_consensus_threshold_exact_for_reachable_vote_totals() -> None:
    """Proved by exhaustive enumeration: at most 6 votes per finding (3 peer tasks + <=3 adjudication rounds)."""
    for n in range(1, 7):
        for q in range(n + 1):
            assert (_consensus(q, n - q) >= 0.75) == (4 * q >= 3 * n)
    first = next((q, n - q) for n in range(1, 5000) for q in range(n + 1)
                 if (_consensus(q, n - q) >= 0.75) != (4 * q >= 3 * n))
    assert first[0] + first[1] > 6  # first rounding counterexample is unreachable
