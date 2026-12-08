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
import tempfile
import unittest

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
OPS_DIR = REPO_ROOT / "ops"
BOOTSTRAP_SH = OPS_DIR / "bootstrap-vps.sh"
COMPOSE_BASE = REPO_ROOT / "docker-compose.yml"
COMPOSE_PROD = REPO_ROOT / "docker-compose.prod.yml"
DOCKERFILE_VPS = REPO_ROOT / "Dockerfile.vps"
DEPLOY_VPS_YML = REPO_ROOT / ".github" / "workflows" / "deploy-vps.yml"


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
        doc = yaml.safe_load(COMPOSE_PROD.read_text(encoding="utf-8"))
        hc = doc["services"]["hub"].get("healthcheck")
        self.assertIsNotNone(hc, "docker-compose.prod.yml must explicitly define services.hub.healthcheck")
        self._assert_hub_healthcheck(hc, "docker-compose.prod.yml")

    def test_compose_base_hub_healthcheck_aligned(self) -> None:
        doc = yaml.safe_load(COMPOSE_BASE.read_text(encoding="utf-8"))
        hc = doc["services"]["hub"].get("healthcheck")
        self.assertIsNotNone(hc, "docker-compose.yml must define services.hub.healthcheck")
        self._assert_hub_healthcheck(hc, "docker-compose.yml")

    def test_dockerfile_vps_healthcheck_headroom(self) -> None:
        lines = _dockerfile_logical_lines(DOCKERFILE_VPS)
        hc_lines = [line for line in lines if line.upper().startswith("HEALTHCHECK ")]
        self.assertEqual(len(hc_lines), 1, f"Expected exactly 1 HEALTHCHECK in Dockerfile.vps, got {hc_lines}")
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

        self.assertIsNotNone(cmd_idx, f"Dockerfile.vps HEALTHCHECK missing CMD: {hc_lines[0]}")
        for key in ("interval", "timeout", "start-period", "retries"):
            self.assertIn(key, opts, f"Dockerfile.vps HEALTHCHECK missing --{key}")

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

    def test_deploy_vps_workflow_wait_timeout_accommodates_hub_ceiling(self) -> None:
        wf = yaml.safe_load(DEPLOY_VPS_YML.read_text(encoding="utf-8"))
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


if __name__ == "__main__":
    unittest.main()
