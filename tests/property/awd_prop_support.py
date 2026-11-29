"""Small helpers shared by the property tests (imported as a top-level module by pytest's
default "prepend" import mode, so keep the name unique)."""

from __future__ import annotations

import functools
import json
from pathlib import Path
from typing import Any

from hypothesis import settings

REPO_ROOT = Path(__file__).resolve().parents[2]


def examples(fraction: float = 1.0, minimum: int = 5) -> int:
    """Scale an example budget with the active Hypothesis profile.

    Expensive properties (ones that spin up a hub or a database per example) use, e.g.,
    ``@settings(max_examples=examples(0.2))``: 10 examples under the ``ci`` profile and
    200 under ``thorough``. The profile is loaded by conftest.py before test modules import.
    """
    return max(minimum, int(settings.default.max_examples * fraction))


@functools.lru_cache(maxsize=None)
def project_manifest(slug: str) -> Any:
    """Parse ``projects/<slug>.json`` once per test session (several are 15-20 MB).

    Treat the result as read-only: it is shared between every test that asks for it."""
    return json.loads((REPO_ROOT / "projects" / f"{slug}.json").read_text(encoding="utf-8"))


def project_slugs() -> list[str]:
    """Every listed project manifest (``projects/*.json`` minus ``_template.json``)."""
    return sorted(p.stem for p in (REPO_ROOT / "projects").glob("*.json") if not p.name.startswith("_"))
