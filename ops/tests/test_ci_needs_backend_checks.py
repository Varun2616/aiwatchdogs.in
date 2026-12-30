"""Unit tests for the rule that decides when CI may skip the Rust and PostgreSQL checks."""

import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "needs-backend-checks.sh"


def needs_backend(*paths: str) -> str:
    out = subprocess.run(
        ["bash", str(SCRIPT)],
        input="".join(f"{p}\n" for p in paths),
        capture_output=True,
        text=True,
        check=True,
    )
    return out.stdout.strip()


class NeedsBackendChecksTests(unittest.TestCase):
    def test_website_only_changes_skip(self) -> None:
        self.assertEqual(
            needs_backend(
                "web/src/pages/HomePage.tsx",
                "web/src/styles/home.css",
                "web/src/lib/tags.ts",
                "web/tests/home.test.mjs",
                "web/package-lock.json",
                "README.md",
            ),
            "false",
        )

    def test_files_the_rust_tests_or_server_read_never_skip(self) -> None:
        for path in (
            "web/src/lib/changelog.json",
            "web/public/enlist.txt",
            "projects/police-finances.json",
            "projects/innocent-but-locked-up/METHODOLOGY.md",
            "crates/aiwatchdogs-hub/src/db.rs",
            "Cargo.lock",
            "Dockerfile.vps",
            "ops/Caddyfile.tunnel",
            "vercel.json",
            ".github/workflows/ci.yml",
            ".github/scripts/needs-backend-checks.sh",
        ):
            with self.subTest(path=path):
                self.assertEqual(needs_backend("web/src/App.tsx", path), "true")

    def test_no_file_list_runs_everything(self) -> None:
        self.assertEqual(needs_backend(), "true")


if __name__ == "__main__":
    unittest.main()
