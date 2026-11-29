"""Hypothesis profiles for the bug-derived property tests in tests/property/.

Every test in this directory encodes the general rule that a bug fixed on main once broke
(see BUGS.md next to this file for the catalogue). Pick a profile with the
``HYPOTHESIS_PROFILE`` environment variable:

* ``ci`` (default): deterministic (``derandomize=True``), no deadline, no example database,
  modest example counts so the whole directory stays well under a minute.
* ``thorough``: random search with 20x the examples and a local example database in
  ``.hypothesis/`` (gitignored), for deep local runs::

      HYPOTHESIS_PROFILE=thorough uv run pytest tests/property -p no:cacheprovider
"""

from __future__ import annotations

import os
from pathlib import Path

from hypothesis import HealthCheck, settings
from hypothesis.database import DirectoryBasedExampleDatabase

_REPO_ROOT = Path(__file__).resolve().parents[2]

settings.register_profile(
    "ci",
    derandomize=True,
    deadline=None,
    database=None,
    max_examples=50,
    print_blob=False,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.register_profile(
    "thorough",
    derandomize=False,
    deadline=None,
    database=DirectoryBasedExampleDatabase(str(_REPO_ROOT / ".hypothesis" / "examples")),
    max_examples=1000,
    print_blob=True,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "ci"))
