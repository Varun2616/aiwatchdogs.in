#!/usr/bin/env python3
"""Regression tests for Wave 3 Ops findings (W3-AWD-H18 & W3-AWD-H19)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest

try:
    import yaml as _yaml
except ModuleNotFoundError:
    _yaml = None

REPO_ROOT = Path(__file__).resolve().parents[2]
OPS_DIR = REPO_ROOT / "ops"
BOOTSTRAP_SH = OPS_DIR / "bootstrap-vps.sh"
COMPOSE_BASE = REPO_ROOT / "docker-compose.yml"
COMPOSE_PROD = REPO_ROOT / "docker-compose.prod.yml"
DOCKERFILE_BASE = REPO_ROOT / "Dockerfile"
DOCKERFILE_VPS = REPO_ROOT / "Dockerfile.vps"
DEPLOY_VPS_YML = REPO_ROOT / ".github" / "workflows" / "deploy-vps.yml"
SYNC_CSC_YML = REPO_ROOT / ".github" / "workflows" / "sync-crowdsourcecompute.yml"
VERIFY_R2_YML = REPO_ROOT / ".github" / "workflows" / "verify-r2-backup.yml"
ANNOUNCE_YML = REPO_ROOT / ".github" / "workflows" / "announce-live-prs.yml"


def _load_yaml(path: Path):
    """Parse YAML via PyYAML, falling back to system python3's PyYAML when run in a minimal venv."""
    if _yaml is not None:
        return _yaml.safe_load(path.read_text(encoding="utf-8"))
    for candidate in ("/usr/bin/python3", "/usr/local/bin/python3"):
        if not os.path.exists(candidate) or os.path.realpath(candidate) == os.path.realpath(sys.executable):
            continue
        proc = subprocess.run(
            [
                candidate,
                "-c",
                "import json, sys, yaml; json.dump(yaml.safe_load(open(sys.argv[1], encoding='utf-8')), sys.stdout, default=str)",
                str(path),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return json.loads(proc.stdout)
    raise unittest.SkipTest("PyYAML is not installed in this Python interpreter or /usr/bin/python3")


def _parse_duration_seconds(raw: str | int | float) -> float:
    """Parse Docker / Compose duration strings (e.g. '300s', '5m', '1m30s') or ns ints."""
    if isinstance(raw, (int, float)):
        # docker compose config --format json encodes durations as integer nanoseconds
        if raw >= 1_000_000_000:
            return raw / 1_000_000_000
        return float(raw)
    text = str(raw).strip()
    if text.isdigit():
        return float(text)
    total = 0.0
    pos = 0
    for match in re.finditer(r"(\d+(?:\.\d+)?)(ns|us|µs|ms|s|m|h)", text):
        if match.start() != pos:
            raise ValueError(f"Unparseable duration: {raw!r}")
        val = float(match.group(1))
        unit = match.group(2)
        scale = {
            "ns": 1e-9,
            "us": 1e-6,
            "µs": 1e-6,
            "ms": 1e-3,
            "s": 1.0,
            "m": 60.0,
            "h": 3600.0,
        }[unit]
        total += val * scale
        pos = match.end()
    if pos != len(text) or pos == 0:
        raise ValueError(f"Unparseable duration: {raw!r}")
    return total


def _extract_sshd_heredoc(script_text: str) -> str:
    match = re.search(
        r"cat\s*>/etc/ssh/sshd_config\.d/00-aiwatchdogs\.conf\s*<<'SSHD'\n(.*?)\nSSHD\b",
        script_text,
        re.DOTALL,
    )
    if not match:
        raise AssertionError(
            "ops/bootstrap-vps.sh must write /etc/ssh/sshd_config.d/00-aiwatchdogs.conf via <<'SSHD'"
        )
    return match.group(1) + "\n"


def _extract_sshd_verify_block(script_text: str) -> str:
    match = re.search(
        r"(if command -v sshd >/dev/null 2>&1;\s*then\n.*?\nfi)",
        script_text,
        re.DOTALL,
    )
    if not match:
        raise AssertionError("Could not locate 'if command -v sshd' block in ops/bootstrap-vps.sh")
    return match.group(1) + "\n"


def _dockerfile_logical_lines(path: Path) -> list[str]:
    out: list[str] = []
    buf = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            out.append(buf.strip())
            buf = ""
    if buf.strip():
        out.append(buf.strip())
    return out


class TestBootstrapSshHardening(unittest.TestCase):
    """W3-AWD-H18: OpenSSH first-match-wins hardening via 00-aiwatchdogs.conf + sshd -T verification."""

    def test_bootstrap_writes_00_dropin_and_removes_legacy_99(self) -> None:
        text = BOOTSTRAP_SH.read_text(encoding="utf-8")

        # Valid bash syntax
        res = subprocess.run(["bash", "-n", str(BOOTSTRAP_SH)], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"bash -n failed: {res.stderr}")

        # Must write 00-aiwatchdogs.conf (not 99-aiwatchdogs.conf) for OpenSSH first-match-wins
        self.assertIn("/etc/ssh/sshd_config.d/00-aiwatchdogs.conf", text)
        self.assertNotIn("cat >/etc/ssh/sshd_config.d/99-aiwatchdogs.conf", text)
        self.assertNotIn("chmod 0644 /etc/ssh/sshd_config.d/99-aiwatchdogs.conf", text)
        self.assertNotRegex(
            text,
            r"Hardens sshd \(/etc/ssh/sshd_config\.d/99-aiwatchdogs\.conf",
        )
        self.assertNotRegex(
            text,
            r"Hardening SSH daemon \(/etc/ssh/sshd_config\.d/99-aiwatchdogs\.conf",
        )

        # Must clean up legacy 99-aiwatchdogs.conf BEFORE validating sshd -t / sshd -T
        rm_match = re.search(r"rm\s+-f\s+/etc/ssh/sshd_config\.d/99-aiwatchdogs\.conf", text)
        self.assertIsNotNone(rm_match, "must remove legacy /etc/ssh/sshd_config.d/99-aiwatchdogs.conf with rm -f")
        sshd_t_match = re.search(r"\bsshd\s+-t\b", text)
        sshd_T_match = re.search(r"\bsshd\s+-T\b", text)
        self.assertIsNotNone(sshd_t_match, "must run sshd -t syntax validation")
        self.assertIsNotNone(sshd_T_match, "must run sshd -T effective config validation")
        assert rm_match and sshd_t_match and sshd_T_match
        self.assertLess(rm_match.start(), sshd_t_match.start())
        self.assertLess(sshd_t_match.start(), sshd_T_match.start())

        # sysctl.d uses last-match-wins, so /etc/sysctl.d/99-aiwatchdogs.conf must remain intact
        self.assertIn("cat >/etc/sysctl.d/99-aiwatchdogs.conf", text)

        # Check required directives inside 00-aiwatchdogs.conf heredoc
        heredoc = _extract_sshd_heredoc(text)
        for directive in (
            "PermitRootLogin no",
            "PasswordAuthentication no",
            "KbdInteractiveAuthentication no",
            "PubkeyAuthentication yes",
            "PermitEmptyPasswords no",
        ):
            self.assertIn(directive, heredoc)

    def test_bootstrap_sshd_T_assertions_behavior(self) -> None:
        text = BOOTSTRAP_SH.read_text(encoding="utf-8")
        verify_block = _extract_sshd_verify_block(text)

        def run_with_mock_sshd(
            sshd_t_rc: int,
            sshd_T_plain_rc: int,
            sshd_T_plain_out: str,
            sshd_T_c_out: str = "",
        ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
            with tempfile.TemporaryDirectory(prefix="awd-sshd-mock-") as td:
                td_path = Path(td)
                bindir = td_path / "bin"
                bindir.mkdir()
                log_file = td_path / "calls.log"

                sshd_mock = bindir / "sshd"
                sshd_mock.write_text(
                    "#!/usr/bin/env bash\n"
                    f"echo \"sshd $*\" >> '{log_file}'\n"
                    'if [ "${1:-}" = "-t" ]; then\n'
                    f"  exit {sshd_t_rc}\n"
                    "fi\n"
                    'if [ "${1:-}" = "-T" ] && [ "${2:-}" = "-C" ]; then\n'
                    "  cat <<'MOCK_C'\n"
                    f"{sshd_T_c_out}\n"
                    "MOCK_C\n"
                    "  exit 0\n"
                    "fi\n"
                    'if [ "${1:-}" = "-T" ]; then\n'
                    f"  if [ {sshd_T_plain_rc} -ne 0 ]; then\n"
                    '    echo "Match User in configuration" >&2\n'
                    f"    exit {sshd_T_plain_rc}\n"
                    "  fi\n"
                    "  cat <<'MOCK_T'\n"
                    f"{sshd_T_plain_out}\n"
                    "MOCK_T\n"
                    "  exit 0\n"
                    "fi\n"
                    "exit 2\n",
                    encoding="utf-8",
                )
                sshd_mock.chmod(stat.S_IRWXU)

                systemctl_mock = bindir / "systemctl"
                systemctl_mock.write_text(
                    "#!/usr/bin/env bash\n"
                    f"echo \"systemctl $*\" >> '{log_file}'\n"
                    "exit 0\n",
                    encoding="utf-8",
                )
                systemctl_mock.chmod(stat.S_IRWXU)

                harness = td_path / "harness.sh"
                harness.write_text(
                    "#!/usr/bin/env bash\nset -euo pipefail\nSSH_PORT=22\n" + verify_block,
                    encoding="utf-8",
                )
                env = dict(os.environ)
                env["PATH"] = f"{bindir}:{env.get('PATH', '')}"
                proc = subprocess.run(
                    ["bash", str(harness)],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
                return proc, calls

        # 1. OpenSSH 9.x lowercase output succeeds and reloads ssh
        proc, calls = run_with_mock_sshd(
            0,
            0,
            "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("sshd -t", calls)
        self.assertIn("sshd -T", calls)
        self.assertTrue(any(c.startswith("systemctl reload ") for c in calls), calls)

        # 2. OpenSSH 10.x CamelCase output succeeds and reloads ssh
        proc, calls = run_with_mock_sshd(
            0,
            0,
            "PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any(c.startswith("systemctl reload ") for c in calls), calls)

        # 3. Overridden passwordauthentication yes fails closed without reloading ssh
        proc, calls = run_with_mock_sshd(
            0,
            0,
            "permitrootlogin no\npasswordauthentication yes\nkbdinteractiveauthentication no\n",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("passwordauthentication no", proc.stderr.lower())
        self.assertFalse(any(c.startswith("systemctl reload ") for c in calls), calls)

        # 4. Overridden permitrootlogin yes fails closed without reloading ssh
        proc, calls = run_with_mock_sshd(
            0,
            0,
            "permitrootlogin yes\npasswordauthentication no\nkbdinteractiveauthentication no\n",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("permitrootlogin no", proc.stderr.lower())
        self.assertFalse(any(c.startswith("systemctl reload ") for c in calls), calls)

        # 5. Overridden kbdinteractiveauthentication yes fails closed without reloading ssh
        proc, calls = run_with_mock_sshd(
            0,
            0,
            "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication yes\n",
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("kbdinteractiveauthentication no", proc.stderr.lower())
        self.assertFalse(any(c.startswith("systemctl reload ") for c in calls), calls)

        # 6. Match-block fallback to `sshd -T -C ...` succeeds cleanly
        proc, calls = run_with_mock_sshd(
            0,
            255,
            "",
            "permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any(c.startswith("sshd -T -C ") for c in calls), calls)
        self.assertTrue(any(c.startswith("systemctl reload ") for c in calls), calls)

        # 7. Syntax failure on sshd -t aborts before reload
        proc, calls = run_with_mock_sshd(255, 0, "")
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(any(c.startswith("systemctl reload ") for c in calls), calls)

    def test_real_sshd_first_match_wins_over_cloud_init(self) -> None:
        sshd_bin = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
        keygen_bin = shutil.which("ssh-keygen")
        if not sshd_bin or not keygen_bin:
            self.skipTest("sshd or ssh-keygen not installed in test environment")

        heredoc = _extract_sshd_heredoc(BOOTSTRAP_SH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="awd-sshd-real-") as td:
            td_path = Path(td)
            host_key = td_path / "ssh_host_ed25519_key"
            subprocess.run(
                [keygen_bin, "-t", "ed25519", "-N", "", "-f", str(host_key)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            conf_d = td_path / "sshd_config.d"
            conf_d.mkdir()
            main_cfg = td_path / "sshd_config"
            main_cfg.write_text(
                f"Include {conf_d}/*.conf\nHostKey {host_key}\n",
                encoding="utf-8",
            )
            # Simulate Ubuntu 24.04 cloud-init drop-ins
            (conf_d / "50-cloud-init.conf").write_text(
                "PasswordAuthentication yes\nPermitRootLogin yes\nKbdInteractiveAuthentication yes\n",
                encoding="utf-8",
            )
            (conf_d / "60-cloudimg-settings.conf").write_text(
                "PasswordAuthentication yes\n",
                encoding="utf-8",
            )

            # Negative control: legacy 99-aiwatchdogs.conf is silently overridden by 50-cloud-init.conf
            legacy = conf_d / "99-aiwatchdogs.conf"
            legacy.write_text(heredoc, encoding="utf-8")
            out_legacy = subprocess.check_output([sshd_bin, "-T", "-f", str(main_cfg)], text=True).lower()
            self.assertIn("passwordauthentication yes", out_legacy)
            self.assertIn("permitrootlogin yes", out_legacy)

            # Fix: 00-aiwatchdogs.conf + removing legacy 99-aiwatchdogs.conf wins first-match-wins
            legacy.unlink()
            (conf_d / "00-aiwatchdogs.conf").write_text(heredoc, encoding="utf-8")
            subprocess.run([sshd_bin, "-t", "-f", str(main_cfg)], check=True, capture_output=True, text=True)
            out_fixed = subprocess.check_output([sshd_bin, "-T", "-f", str(main_cfg)], text=True).lower()
            self.assertRegex(out_fixed, r"(?m)^passwordauthentication\s+no$")
            self.assertRegex(out_fixed, r"(?m)^permitrootlogin\s+no$")
            self.assertRegex(out_fixed, r"(?m)^kbdinteractiveauthentication\s+no$")


class TestHubHealthcheckAndDeployTimeout(unittest.TestCase):
    """W3-AWD-H19: Hub healthcheck headroom for 2.67 GB SQLite migrations & manifest syncs."""

    def _assert_hub_healthcheck(self, hc: dict, source_label: str) -> None:
        self.assertIsInstance(hc, dict, f"{source_label}: missing hub healthcheck")
        start_period = _parse_duration_seconds(hc["start_period"])
        interval = _parse_duration_seconds(hc["interval"])
        timeout = _parse_duration_seconds(hc["timeout"])
        retries = int(hc["retries"])

        self.assertGreaterEqual(
            start_period,
            240.0,
            f"{source_label}: start_period={start_period}s must be >= 240s",
        )
        self.assertEqual(start_period, 300.0, f"{source_label}: expected start_period=300s")
        self.assertLessEqual(interval, 15.0, f"{source_label}: interval={interval}s should be fast (<= 15s)")
        self.assertEqual(interval, 10.0, f"{source_label}: expected interval=10s")
        self.assertGreaterEqual(timeout, 3.0, f"{source_label}: timeout={timeout}s too tight")
        self.assertGreaterEqual(retries, 6, f"{source_label}: retries={retries} must be >= 6")

        total_ceiling = start_period + interval * retries
        self.assertGreaterEqual(
            total_ceiling,
            360.0,
            f"{source_label}: total ceiling {total_ceiling}s must be >= 360s",
        )

        test_cmd = " ".join(hc["test"]) if isinstance(hc["test"], list) else str(hc["test"])
        self.assertIn("/health?live=1", test_cmd)
        self.assertIn("db_ok", test_cmd)

    def test_compose_prod_hub_healthcheck_headroom(self) -> None:
        doc = _load_yaml(COMPOSE_PROD)
        hc = doc["services"]["hub"].get("healthcheck")
        self.assertIsNotNone(hc, "docker-compose.prod.yml must explicitly define services.hub.healthcheck")
        self._assert_hub_healthcheck(hc, "docker-compose.prod.yml")

    def test_compose_base_hub_healthcheck_aligned(self) -> None:
        doc = _load_yaml(COMPOSE_BASE)
        hc = doc["services"]["hub"].get("healthcheck")
        self.assertIsNotNone(hc, "docker-compose.yml must define services.hub.healthcheck")
        self._assert_hub_healthcheck(hc, "docker-compose.yml")

    def _assert_dockerfile_healthcheck(self, dockerfile: Path) -> None:
        lines = _dockerfile_logical_lines(dockerfile)
        hc_lines = [line for line in lines if line.upper().startswith("HEALTHCHECK ")]
        self.assertEqual(len(hc_lines), 1, f"Expected exactly 1 HEALTHCHECK in {dockerfile.name}, got {hc_lines}")
        tokens = shlex.split(hc_lines[0])

        opts: dict[str, str] = {}
        cmd_idx = None
        for idx, tok in enumerate(tokens[1:], start=1):
            if tok == "CMD":
                cmd_idx = idx
                break
            if tok.startswith("--") and "=" in tok:
                k, v = tok[2:].split("=", 1)
                opts[k] = v

        self.assertIsNotNone(cmd_idx, f"{dockerfile.name} HEALTHCHECK missing CMD: {hc_lines[0]}")
        for key in ("interval", "timeout", "start-period", "retries"):
            self.assertIn(key, opts, f"{dockerfile.name} HEALTHCHECK missing --{key}")

        start_period = _parse_duration_seconds(opts["start-period"])
        interval = _parse_duration_seconds(opts["interval"])
        timeout = _parse_duration_seconds(opts["timeout"])
        retries = int(opts["retries"])

        self.assertGreaterEqual(start_period, 240.0)
        self.assertEqual(start_period, 300.0)
        self.assertLessEqual(interval, 15.0)
        self.assertEqual(interval, 10.0)
        self.assertGreaterEqual(timeout, 3.0)
        self.assertGreaterEqual(retries, 6)
        self.assertGreaterEqual(start_period + interval * retries, 360.0)

        cmd_str = " ".join(tokens[cmd_idx + 1 :])
        self.assertIn("/health?live=1", cmd_str)
        self.assertIn("db_ok", cmd_str)

    def test_dockerfile_vps_healthcheck_headroom(self) -> None:
        self._assert_dockerfile_healthcheck(DOCKERFILE_VPS)

    def test_ops09_self_hosted_dockerfile_catalog_index_and_healthcheck(self) -> None:
        self._assert_dockerfile_healthcheck(DOCKERFILE_BASE)
        base_text = DOCKERFILE_BASE.read_text(encoding="utf-8")
        self.assertIn(
            "RUN /usr/local/bin/aiwatchdogs-hub --projects-dir /app/projects --write-catalog-index",
            base_text,
        )

    def test_deploy_vps_workflow_wait_timeout_accommodates_hub_ceiling(self) -> None:
        wf = _load_yaml(DEPLOY_VPS_YML)
        job = wf["jobs"]["deploy-vps"]
        job_timeout_s = int(job["timeout-minutes"]) * 60
        run_script = job["steps"][0]["run"]

        # Syntax-check outer deploy script
        with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as fh:
            fh.write("#!/usr/bin/env bash\n" + run_script)
            tmp_script = Path(fh.name)
        try:
            res = subprocess.run(["bash", "-n", str(tmp_script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"deploy-vps.yml run script failed bash -n: {res.stderr}")
        finally:
            tmp_script.unlink(missing_ok=True)

        # Ensure `up -d --remove-orphans --wait` accommodates hub's 360s ceiling (+ sidecar startup)
        up_match = re.search(
            r'docker compose "\$\{COMPOSE_ARGS\[@\]\}" up -d --remove-orphans --wait([^\n]*)',
            run_script,
        )
        self.assertIsNotNone(up_match, "Expected main docker compose up -d --remove-orphans --wait command")
        assert up_match
        flags = up_match.group(1)
        wt_match = re.search(r"--wait-timeout(?:=|\s+)(\d+)", flags)
        self.assertIsNotNone(wt_match, "deploy-vps.yml should set explicit --wait-timeout >= 420")
        assert wt_match
        wait_timeout = int(wt_match.group(1))
        self.assertGreaterEqual(wait_timeout, 420, f"--wait-timeout {wait_timeout}s must comfortably exceed 360s hub ceiling")
        self.assertLess(wait_timeout, job_timeout_s, "--wait-timeout must fit inside deploy-vps job timeout-minutes")

        # Keep SSH alive across multi-minute SQLite migrations / manifest syncs
        self.assertIn("ServerAliveInterval=", run_script)

    def test_merged_docker_compose_prod_config_healthcheck(self) -> None:
        if not shutil.which("docker"):
            self.skipTest("docker not available")
        ver = subprocess.run(["docker", "compose", "version"], capture_output=True, text=True)
        if ver.returncode != 0:
            self.skipTest("docker compose v2 plugin not available")

        for profile in ("tunnel", "tls"):
            res = subprocess.run(
                [
                    "docker",
                    "compose",
                    "-f",
                    str(COMPOSE_BASE),
                    "-f",
                    str(COMPOSE_PROD),
                    "--profile",
                    profile,
                    "config",
                    "--format",
                    "json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=True,
            )
            cfg = json.loads(res.stdout)
            self._assert_hub_healthcheck(
                cfg["services"]["hub"]["healthcheck"],
                f"merged docker-compose prod ({profile})",
            )


def _workflow_on(wf: dict) -> dict:
    return wf.get(True) or wf.get("true") or wf.get("on") or {}


class TestOpsRemediationInvariants(unittest.TestCase):
    """Regression tests for OPS-01 through OPS-12 and CHK-02/CHK-03."""

    def test_ops01_chk02_sync_workflow_trust_boundary_and_retry(self) -> None:
        wf = _load_yaml(SYNC_CSC_YML)
        prep_steps = wf["jobs"]["prepare-sync"]["steps"]
        open_steps = wf["jobs"]["open-pr"]["steps"]

        check_run = next(s["run"] for s in prep_steps if s.get("id") == "check")
        open_run = next(s["run"] for s in open_steps if "Validate allowlisted patch" in s.get("name", ""))

        # Syntax check both bash scripts
        for label, script in (("prepare-sync.check", check_run), ("open-pr.validate", open_run)):
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False, encoding="utf-8") as fh:
                fh.write("#!/usr/bin/env bash\n" + script)
                tmp_path = Path(fh.name)
            try:
                res = subprocess.run(["bash", "-n", str(tmp_path)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"{label} failed bash -n: {res.stderr}")
            finally:
                tmp_path.unlink(missing_ok=True)

        # CHK-02: Bounded retry/backoff on transient HTTP 5xx/429 and gh api calls
        self.assertIn("def fetch_bytes_with_retry(", check_run)
        self.assertIn("TRANSIENT_HTTP_CODES = {429, 500, 502, 503, 504}", check_run)
        self.assertIn("install_bytes = fetch_bytes_with_retry(install_url)", check_run)
        self.assertIn("def _gh_api_exec(", check_run)

        # OPS-01 & REV-O03: Job 2 independently verifies TARGET_REV, rejects downgrades against
        # checked-out Cargo.toml rev, verifies install.sh SHA-256 & RELEASE_TAG, enforces byte-exact
        # deterministic edits for Cargo.toml / templates.rs / README.md, and audits Cargo.lock via tomllib.
        self.assertIn("def fetch_bytes_with_retry(", open_run)
        self.assertIn("compare/{target_rev}...main", open_run)
        self.assertIn('if not (event_name == "workflow_dispatch" and input_rev) and pre_cargo_rev != target_rev:', open_run)
        self.assertIn("compare/{target_rev}...{pre_cargo_rev}", open_run)
        self.assertIn('if cmp_local.get("status") == "ahead":', open_run)
        self.assertIn("verified_install_sha256 != expected_install_sha256", open_run)
        self.assertIn("git/ref/tags/{release_tag}", open_run)
        self.assertIn("if cargo_toml != expected_cargo_toml:", open_run)
        self.assertIn("if templates_rs != expected_templates:", open_run)
        self.assertIn("if readme != expected_readme:", open_run)
        self.assertIn("import tomllib", open_run)
        self.assertIn('CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"', open_run)
        self.assertIn("if post_ws != pre_ws:", open_run)

    def test_ops02_ops03_ops05_deploy_vps_and_r2_workflow_hardening(self) -> None:
        wf = _load_yaml(DEPLOY_VPS_YML)
        on_cfg = _workflow_on(wf)
        dp_input = on_cfg["workflow_dispatch"]["inputs"]["deploy_profile"]

        # OPS-02: deploy_profile defaults to "auto" so manual dispatch does not shadow vars.VPS_DEPLOY_PROFILE
        self.assertEqual(dp_input["default"], "auto")
        self.assertEqual(dp_input["options"], ["auto", "tunnel", "tls"])

        deploy_step = wf["jobs"]["deploy-vps"]["steps"][0]
        self.assertIn("INPUT_DEPLOY_PROFILE", deploy_step["env"])
        self.assertIn("VAR_DEPLOY_PROFILE", deploy_step["env"])

        # Execute the exact profile-resolution logic from deploy-vps
        profile_block_match = re.search(
            r'(if \[ -n "\$\{INPUT_DEPLOY_PROFILE\}" \].*?fi)',
            deploy_step["run"],
            re.DOTALL,
        )
        self.assertIsNotNone(profile_block_match)
        assert profile_block_match
        for inp, var, expected in (
            ("auto", "tls", "tls"),
            ("auto", "", "tunnel"),
            ("", "tls", "tls"),
            ("tls", "tunnel", "tls"),
            ("tunnel", "tls", "tunnel"),
        ):
            out = subprocess.check_output(
                ["bash", "-c", f"set -euo pipefail\n{profile_block_match.group(1)}\nprintf '%s' \"$DEPLOY_PROFILE\""],
                env={**os.environ, "INPUT_DEPLOY_PROFILE": inp, "VAR_DEPLOY_PROFILE": var},
                text=True,
            )
            self.assertEqual(out, expected, f"inp={inp!r}, var={var!r} -> {out!r} != {expected!r}")

        # OPS-02: verify-r2-backup.yml r2_path defaults to empty string so vars.LITESTREAM_R2_PATH is honored
        r2_wf = _load_yaml(VERIFY_R2_YML)
        r2_input = _workflow_on(r2_wf)["workflow_dispatch"]["inputs"]["r2_path"]
        self.assertEqual(r2_input["default"], "")

        # OPS-03: build-and-push only emits :latest on refs/heads/main
        meta_step = next(s for s in wf["jobs"]["build-and-push"]["steps"] if s.get("id") == "meta")
        build_step = next(s for s in wf["jobs"]["build-and-push"]["steps"] if s.get("id") == "build")
        self.assertEqual(build_step["with"]["tags"], "${{ steps.meta.outputs.tags }}")
        for ref_name, expect_latest in (("refs/heads/main", True), ("refs/heads/feat-branch", False)):
            with tempfile.NamedTemporaryFile("w+", delete=False, encoding="utf-8") as gh_out:
                out_path = Path(gh_out.name)
            try:
                subprocess.run(
                    ["bash", "-c", meta_step["run"]],
                    env={
                        **os.environ,
                        "REPO_OWNER": "aiwatchdogsindia",
                        "COMMIT_SHA": "a" * 40,
                        "REF_NAME": ref_name,
                        "GITHUB_OUTPUT": str(out_path),
                    },
                    check=True,
                )
                content = out_path.read_text(encoding="utf-8")
                self.assertIn(f"ghcr.io/aiwatchdogsindia/aiwatchdogs-hub:{'a' * 40}", content)
                if expect_latest:
                    self.assertIn("ghcr.io/aiwatchdogsindia/aiwatchdogs-hub:latest", content)
                else:
                    self.assertNotIn(":latest", content)
            finally:
                out_path.unlink(missing_ok=True)

        # OPS-05: mark-deploy-pending gated on main; record-deploy-status resolves every pending state
        self.assertIn("refs/heads/main", str(wf["jobs"]["mark-deploy-pending"].get("if", "")))
        rec_job = wf["jobs"]["record-deploy-status"]
        self.assertIn("needs.mark-deploy-pending.result == 'success'", str(rec_job["if"]))
        rec_run = rec_job["steps"][0]["run"]
        self.assertIn('"${DEPLOY_SKIPPED}" = "true"', rec_run)
        self.assertIn('"${DEPLOY_RESULT}" = "skipped"', rec_run)

    def test_ops04_ops06_bootstrap_ssh_lockout_guard_and_atomic_ufw_reconcile(self) -> None:
        text = BOOTSTRAP_SH.read_text(encoding="utf-8")

        # OPS-04 & REV-O02: sudo membership + visudo-validated NOPASSWD sudoers drop-in for locked/empty passwords
        # + fail-closed unrestricted authorized_keys check BEFORE writing 00-aiwatchdogs.conf
        self.assertIn('usermod -aG sudo "${DEPLOY_USER}"', text)
        self.assertIn("visudo -cf", text)
        self.assertIn("90-aiwatchdogs-deploy", text)
        key_guard_idx = text.find("refusing to disable root/password SSH login")
        sshd_dropin_idx = text.find("cat >/etc/ssh/sshd_config.d/00-aiwatchdogs.conf")
        self.assertGreater(key_guard_idx, 0)
        self.assertLess(key_guard_idx, sshd_dropin_idx)

        # Behavioral test for REV-O02 sudoers drop-in block (locked vs passworded vs visudo failure)
        sudoers_block = re.search(
            r'(SUDOERS_DIR="\$\{SUDOERS_DIR:-/etc/sudoers\.d\}".*?\nfi\n)',
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(sudoers_block, "Could not locate REV-O02 sudoers block in ops/bootstrap-vps.sh")
        assert sudoers_block

        with tempfile.TemporaryDirectory(prefix="awd-sudoers-mock-") as td:
            td_path = Path(td)
            bindir = td_path / "bin"
            bindir.mkdir()
            sudoers_dir = td_path / "sudoers.d"
            sudoers_dir.mkdir()

            passwd_mock = bindir / "passwd"
            passwd_mock.write_text(
                '#!/usr/bin/env bash\necho "${2:-aiwatchdogs} ${MOCK_PASSWD_STATE:-L} 2026-12-27 0 99999 7 -1"\n',
                encoding="utf-8",
            )
            passwd_mock.chmod(stat.S_IRWXU)

            visudo_mock = bindir / "visudo"
            visudo_mock.write_text(
                '#!/usr/bin/env bash\nexit "${MOCK_VISUDO_RC:-0}"\n',
                encoding="utf-8",
            )
            visudo_mock.chmod(stat.S_IRWXU)

            # Strip -o/-g root so non-root test runner can test mode 0440 installation cleanly
            install_mock = bindir / "install"
            install_mock.write_text(
                "#!/usr/bin/env bash\n"
                "args=()\n"
                'while [ "$#" -gt 0 ]; do\n'
                '  case "$1" in\n'
                '    -o|-g) shift 2 ;;\n'
                '    *) args+=("$1"); shift ;;\n'
                "  esac\n"
                "done\n"
                'exec /usr/bin/install "${args[@]}"\n',
                encoding="utf-8",
            )
            install_mock.chmod(stat.S_IRWXU)

            harness = td_path / "sudoers.sh"
            harness.write_text(
                "#!/usr/bin/env bash\nset -euo pipefail\n" + sudoers_block.group(1),
                encoding="utf-8",
            )
            base_env = {
                **os.environ,
                "PATH": f"{bindir}:{os.environ.get('PATH', '')}",
                "DEPLOY_USER": "aiwatchdogs",
                "SUDOERS_DIR": str(sudoers_dir),
            }
            dropin = sudoers_dir / "90-aiwatchdogs-deploy"

            # 1. Locked password (L) -> installs 0440 NOPASSWD drop-in after visudo -cf
            proc_l = subprocess.run(
                ["bash", str(harness)],
                env={**base_env, "MOCK_PASSWD_STATE": "L", "MOCK_VISUDO_RC": "0"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_l.returncode, 0, proc_l.stderr)
            self.assertTrue(dropin.exists())
            self.assertEqual(stat.S_IMODE(dropin.stat().st_mode), 0o440)
            self.assertIn("aiwatchdogs ALL=(ALL) NOPASSWD:ALL", dropin.read_text(encoding="utf-8"))
            dropin.chmod(0o600)
            dropin.unlink()

            # 2. visudo validation failure aborts without installing drop-in
            proc_bad = subprocess.run(
                ["bash", str(harness)],
                env={**base_env, "MOCK_PASSWD_STATE": "L", "MOCK_VISUDO_RC": "1"},
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc_bad.returncode, 0)
            self.assertFalse(dropin.exists())

            # 3. Active password (P) -> does NOT install NOPASSWD drop-in
            proc_p = subprocess.run(
                ["bash", str(harness)],
                env={**base_env, "MOCK_PASSWD_STATE": "P", "MOCK_VISUDO_RC": "0"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_p.returncode, 0, proc_p.stderr)
            self.assertFalse(dropin.exists())

        # Behavioral test for REV-O02 authorized_keys priority, cloud-init stub rejection, and SSH_AUTHORIZED_KEY overwrite
        auth_block = re.search(
            r"(has_unrestricted_ssh_key\(\) \{.*?\nfi\n)(?=mkdir -p /etc/ssh/sshd_config\.d)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(auth_block, "Could not locate REV-O02 authorized_keys block in ops/bootstrap-vps.sh")
        assert auth_block

        cloud_init_stub = (
            'no-port-forwarding,no-agent-forwarding,no-X11-forwarding,'
            'command="echo \'Please login as the user \\"ubuntu\\" rather than the user \\"root\\".\';echo;sleep 10;exit 142" '
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQStubKey root@cloud"
        )
        valid_sudo_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidSudoUserKey1234567890 ubuntu@host"
        valid_root_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIValidRootUserKey1234567890 root@host"
        valid_explicit_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExplicitEnvKey1234567890 ops@host"

        def run_auth_case(
            *,
            deploy_existing: str | None = None,
            sudo_key: str | None = None,
            root_key: str | None = None,
            explicit_key: str = "",
            sudo_user: str = "",
        ) -> tuple[subprocess.CompletedProcess[str], str | None]:
            with tempfile.TemporaryDirectory(prefix="awd-sshkeys-mock-") as td:
                td_path = Path(td)
                bindir = td_path / "bin"
                bindir.mkdir()
                deploy_home = td_path / "home-deploy"
                sudo_home = td_path / "home-sudo"
                root_auth = td_path / "root-authorized_keys"
                deploy_home.mkdir()
                sudo_home.mkdir()
                if deploy_existing is not None:
                    (deploy_home / ".ssh").mkdir()
                    (deploy_home / ".ssh" / "authorized_keys").write_text(deploy_existing + "\n", encoding="utf-8")
                if sudo_key is not None:
                    (sudo_home / ".ssh").mkdir()
                    (sudo_home / ".ssh" / "authorized_keys").write_text(sudo_key + "\n", encoding="utf-8")
                if root_key is not None:
                    root_auth.write_text(root_key + "\n", encoding="utf-8")

                getent_mock = bindir / "getent"
                getent_mock.write_text(
                    "#!/usr/bin/env bash\n"
                    'if [ "${2:-}" = "aiwatchdogs" ]; then\n'
                    f'  echo "aiwatchdogs:x:1000:1000:::{deploy_home}:/bin/bash" | sed "s/:::/::/"\n'
                    'elif [ "${2:-}" = "ubuntu" ]; then\n'
                    f'  echo "ubuntu:x:1001:1001:::{sudo_home}:/bin/bash" | sed "s/:::/::/"\n'
                    "fi\n",
                    encoding="utf-8",
                )
                getent_mock.chmod(stat.S_IRWXU)

                install_mock = bindir / "install"
                install_mock.write_text(
                    "#!/usr/bin/env bash\n"
                    "args=()\n"
                    'while [ "$#" -gt 0 ]; do\n'
                    '  case "$1" in\n'
                    '    -o|-g) shift 2 ;;\n'
                    '    *) args+=("$1"); shift ;;\n'
                    "  esac\n"
                    "done\n"
                    'exec /usr/bin/install "${args[@]}"\n',
                    encoding="utf-8",
                )
                install_mock.chmod(stat.S_IRWXU)

                chown_mock = bindir / "chown"
                chown_mock.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                chown_mock.chmod(stat.S_IRWXU)

                harness = td_path / "auth.sh"
                harness.write_text(
                    "#!/usr/bin/env bash\nset -euo pipefail\n" + auth_block.group(1),
                    encoding="utf-8",
                )
                env = {
                    **os.environ,
                    "PATH": f"{bindir}:{os.environ.get('PATH', '')}",
                    "DEPLOY_USER": "aiwatchdogs",
                    "SUDO_USER": sudo_user,
                    "ROOT_AUTH_KEYS": str(root_auth),
                    "SSH_AUTHORIZED_KEY": explicit_key,
                }
                proc = subprocess.run(["bash", str(harness)], env=env, capture_output=True, text=True)
                out_file = deploy_home / ".ssh" / "authorized_keys"
                out_text = out_file.read_text(encoding="utf-8") if out_file.exists() else None
                return proc, out_text

        # Case 1: SUDO_USER valid key wins over /root cloud-init stub
        proc, out_keys = run_auth_case(sudo_user="ubuntu", sudo_key=valid_sudo_key, root_key=cloud_init_stub)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((out_keys or "").strip(), valid_sudo_key)

        # Case 2: Only /root cloud-init stub -> fails closed without writing stub to DEPLOY_USER
        proc, out_keys = run_auth_case(root_key=cloud_init_stub)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIsNone(out_keys)

        # Case 3: Existing stub in DEPLOY_USER's authorized_keys is overwritten by explicit SSH_AUTHORIZED_KEY
        proc, out_keys = run_auth_case(deploy_existing=cloud_init_stub, explicit_key=valid_explicit_key)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((out_keys or "").strip(), valid_explicit_key)

        # Case 4: Valid key only in /root/.ssh/authorized_keys still succeeds when SUDO_USER is absent
        proc, out_keys = run_auth_case(root_key=valid_root_key)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual((out_keys or "").strip(), valid_root_key)

        # OPS-06: never invoke ufw --force reset; execute extracted UFW reconciliation against mock ufw
        self.assertNotRegex(text, r"(?m)^\s*ufw\s+--force\s+reset\b")
        ufw_block = re.search(
            r"(ufw default deny incoming >/dev/null\n.*?\nsysctl -w net\.ipv4\.ip_forward=1 >/dev/null)",
            text,
            re.DOTALL,
        )
        self.assertIsNotNone(ufw_block, "Could not locate UFW reconciliation block in ops/bootstrap-vps.sh")
        assert ufw_block

        with tempfile.TemporaryDirectory(prefix="awd-ufw-mock-") as td:
            td_path = Path(td)
            bindir = td_path / "bin"
            bindir.mkdir()
            calls_log = td_path / "ufw.log"

            ufw_mock = bindir / "ufw"
            ufw_mock.write_text(
                "#!/usr/bin/env bash\n"
                f"echo \"ufw $*\" >> '{calls_log}'\n"
                'if [ "${1:-}" = "status" ] && [ "${2:-}" = "numbered" ]; then\n'
                "  cat <<'STAT'\n"
                "Status: active\n\n"
                "     To                         Action      From\n"
                "     --                         ------      ----\n"
                "[ 1] 22/tcp                     LIMIT IN    Anywhere                   # SSH rate-limited\n"
                "[ 2] 443/tcp                    ALLOW IN    198.51.100.0/24            # Cloudflare IPv4 HTTPS\n"
                "[ 3] 443/tcp                    ALLOW IN    173.245.48.0/20            # Cloudflare IPv4 HTTPS\n"
                "[ 4] 443/udp                    ALLOW IN    173.245.48.0/20            # Cloudflare IPv4 HTTP3\n"
                "[ 5] 443/tcp (v6)               ALLOW IN    2001:db8::/32              # Cloudflare IPv6 HTTPS\n"
                "[ 6] 443/tcp (v6)               ALLOW IN    2400:cb00::/32             # Cloudflare IPv6 HTTPS\n"
                "STAT\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            ufw_mock.chmod(stat.S_IRWXU)

            sysctl_mock = bindir / "sysctl"
            sysctl_mock.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            sysctl_mock.chmod(stat.S_IRWXU)

            harness = td_path / "reconcile.sh"
            harness.write_text(
                "#!/usr/bin/env bash\nset -euo pipefail\n"
                "SSH_PORT=22\nALLOW_MODE=cloudflare\n"
                'CF_V4_LIST=("173.245.48.0/20")\n'
                'CF_V6_LIST=("2400:cb00::/32")\n'
                + ufw_block.group(1)
                + "\n",
                encoding="utf-8",
            )
            env = {**os.environ, "PATH": f"{bindir}:{os.environ.get('PATH', '')}"}
            proc = subprocess.run(["bash", str(harness)], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            calls = calls_log.read_text(encoding="utf-8").splitlines()
            self.assertFalse(any("reset" in c for c in calls), calls)
            delete_calls = [c for c in calls if c.startswith("ufw --force delete ")]
            # Only stale rules [5] and [2] are deleted, strictly in descending index order; SSH [1] untouched.
            self.assertEqual(delete_calls, ["ufw --force delete 5", "ufw --force delete 2"])
            # New allow rules precede deletes (add-before-remove).
            last_allow = max(i for i, c in enumerate(calls) if c.startswith("ufw allow "))
            first_delete = min(i for i, c in enumerate(calls) if c.startswith("ufw --force delete "))
            self.assertLess(last_allow, first_delete)

    def test_ops07_announce_live_prs_resolves_short_sha(self) -> None:
        wf = _load_yaml(ANNOUNCE_YML)
        script = wf["jobs"]["announce"]["steps"][0]["run"]
        self.assertIn('if [ "${#SHA}" -lt 40 ]; then', script)
        self.assertIn('gh api "repos/${REPO}/commits/${SHA}" --jq \'.sha\'', script)
        self.assertIn('SHA="${SHA,,}"', script)

    def test_ops11_ops12_makefile_and_docs_structural_parity(self) -> None:
        makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertGreaterEqual(makefile.count("unittest discover -s ops/tests -p 'test_*.py'"), 2)

        # Canonical assigned project count & codes match README.md and CONTRIBUTING.md
        # (use CANONICAL_PROJECT_CODES rather than raw projects/*.json count so external
        # community project PRs adding a manifest without a P# code never fail CI).
        schema_rs = (REPO_ROOT / "crates" / "aiwatchdogs-projects" / "src" / "schema.rs").read_text(encoding="utf-8")
        canonical_codes = re.findall(r'\(\s*"[^"]+"\s*,\s*"(P\d+)"\s*\)', schema_rs)
        n_canonical = len(canonical_codes)
        active_manifests = sorted(
            p for p in (REPO_ROOT / "projects").glob("*.json") if p.name != "_template.json"
        )
        self.assertGreaterEqual(len(active_manifests), n_canonical)
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        contrib = (REPO_ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
        self.assertIn(f"**{n_canonical} active projects** (`P1`–`P{n_canonical}`)", readme)
        self.assertIn(f"{n_canonical} active project manifests (P1–P{n_canonical})", contrib)
        for code in ("P34", "P35", "P36", "P37", "P38"):
            self.assertIn(f"**`{code}`**", readme)

        # Structural non-empty checks on THIRD_PARTY_NOTICES.md (avoid strict 1-to-1 lockfile
        # equality in PR-gating CI so Dependabot & sync-crowdsourcecompute PRs are not blocked: REV-O01).
        tpn = (REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        tpn_rust = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \| `[^`]+` \| http", tpn, re.M)
        tpn_npm = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \| `[^`]+` \| (?:dev|runtime)", tpn, re.M)
        self.assertGreater(len(tpn_rust), 100, "THIRD_PARTY_NOTICES.md Rust crate table appears truncated")
        self.assertGreater(len(tpn_npm), 20, "THIRD_PARTY_NOTICES.md npm package table appears truncated")

        # Schema version and README.md crowdsourcecompute version (synced automatically by sync-crowdsourcecompute.yml)
        db_rs = (REPO_ROOT / "crates" / "aiwatchdogs-hub" / "src" / "db.rs").read_text(encoding="utf-8")
        latest_schema = int(re.search(r"pub\s+const\s+LATEST_SCHEMA_VERSION\s*:\s*i64\s*=\s*(\d+)\s*;", db_rs).group(1))
        lock = tomllib.loads((REPO_ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        csc_ver = next(p["version"] for p in lock["package"] if p["name"] == "crowdsourcecompute")

        self.assertIn(f"Schema v{latest_schema}", readme)
        self.assertIn(f"Schema v{latest_schema}", contrib)
        self.assertIn(f"`crowdsourcecompute` v{csc_ver}", readme)


if __name__ == "__main__":
    unittest.main()
