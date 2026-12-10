"""Integration tests: run the Bash scripts for real on this VM against
synthetic fixtures and assert on their actual output.

These tests execute the scripts (subprocess, bash) — they are not mocks.
Fixtures are built in tmp_path so nothing on the host is modified.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH_DIR = ROOT / "scripts" / "bash"


def run(script: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(BASH_DIR / script), *args],
        capture_output=True, text=True, cwd=cwd or ROOT, timeout=120,
    )


def test_linux_audit_finds_world_writable_and_suid(tmp_path):
    target = tmp_path / "scan"
    target.mkdir()
    (target / "open.txt").write_text("lab")
    (target / "open.txt").chmod(0o666)
    suid = target / "suid-tool"
    suid.write_text("#!/bin/sh\necho hi\n")
    suid.chmod(0o4755)
    (target / "normal.txt").write_text("lab")
    (target / "normal.txt").chmod(0o644)

    result = run("linux_audit.sh", "--scan-dirs", str(target), "--max-results", "50")
    assert result.returncode == 0, result.stderr
    assert "## SECTION: world_writable_files" in result.stdout
    assert "open.txt" in result.stdout
    assert "normal.txt" not in result.stdout.split("## SECTION: suid_binaries")[0]
    assert "suid-tool" in result.stdout
    assert "## SECTION: sysctl_checks" in result.stdout
    assert "net.ipv4.ip_forward=" in result.stdout
    assert "## SECTION: user_audit" in result.stdout
    assert "uid0_accounts:" in result.stdout


def test_linux_audit_counts_match_listed_files(tmp_path):
    target = tmp_path / "scan"
    target.mkdir()
    for name in ("a.txt", "b.txt"):
        p = target / name
        p.write_text("x")
        p.chmod(0o666)
    result = run("linux_audit.sh", "--scan-dirs", str(target))
    assert result.returncode == 0
    ww = result.stdout.split("## SECTION: world_writable_files")[1].split("## SECTION:")[0]
    assert "count=2" in ww
    assert "a.txt" in ww and "b.txt" in ww


def test_linux_audit_help_and_bad_option():
    assert run("linux_audit.sh", "--help").returncode == 0
    assert run("linux_audit.sh", "--nope").returncode == 2


def test_ssh_failed_logons_on_sample_log():
    result = run("ssh_failed_logons.sh", "--log", str(ROOT / "data" / "sample_auth.log"))
    assert result.returncode == 0, result.stderr
    assert "203.0.113.45 9" in result.stdout
    assert "198.51.100.23 3" in result.stdout
    assert "192.0.2.77 2" in result.stdout
    assert "root 6" in result.stdout
    assert "total_failed=14" in result.stdout
    assert "unique_source_ips=3" in result.stdout
    # The successful login must not be counted as a failure.
    assert "10.0.0.5" not in result.stdout


def test_ssh_failed_logons_empty_log(tmp_path):
    empty = tmp_path / "empty.log"
    empty.write_text("Dec  7 08:00:00 labhost sshd[1]: Accepted password for akhil from 10.0.0.5 port 1 ssh2\n")
    result = run("ssh_failed_logons.sh", "--log", str(empty))
    assert result.returncode == 0
    assert "total_failed=0" in result.stdout
    assert "unique_source_ips=0" in result.stdout


def test_ssh_failed_logons_missing_log():
    result = run("ssh_failed_logons.sh", "--log", "/nonexistent/auth.log")
    assert result.returncode == 2


def test_run_all_produces_summary_json(tmp_path):
    out_dir = tmp_path / "reports"
    result = subprocess.run(
        ["bash", str(BASH_DIR / "run_all.sh"), "--out-dir", str(out_dir),
         "--auth-log", str(ROOT / "data" / "sample_auth.log")],
        capture_output=True, text=True, cwd=ROOT, timeout=180,
    )
    assert result.returncode == 0, result.stderr
    assert (out_dir / "linux_audit.txt").exists()
    assert (out_dir / "ssh_failed_logons.txt").exists()
    summary = (out_dir / "summary.json")
    assert summary.exists()
    import json
    data = json.loads(summary.read_text())
    assert data["ssh_total_failed"] == 14
    assert data["ssh_top_source_ip"]["name"] == "203.0.113.45"
    assert data["sysctl_pass"] + data["sysctl_fail"] == 8


def test_report_cli_end_to_end(tmp_path):
    audit = tmp_path / "audit.txt"
    ssh = tmp_path / "ssh.txt"
    audit.write_text("## SECTION: world_writable_files\ncount=0\n## SECTION: suid_binaries\ncount=0\n"
                     "## SECTION: sysctl_checks\nnet.ipv4.ip_forward=0 expected=0 PASS\n")
    ssh.write_text("## SECTION: summary\ntotal_failed=0\nunique_source_ips=0\n")
    out = tmp_path / "summary.json"
    result = subprocess.run(
        [sys.executable, "-m", "src.toolkit_report", "--audit", str(audit),
         "--ssh", str(ssh), "--out", str(out)],
        capture_output=True, text=True, cwd=ROOT, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "World-writable files: 0" in result.stdout
    assert out.exists()
