"""Unit tests for the audit-output parsers in src/toolkit_report.py.

All inputs are synthetic strings defined here; no live system data.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.toolkit_report import build_summary, parse_linux_audit, parse_sections, parse_ssh_failures

AUDIT_SAMPLE = """## SECTION: meta
host=labhost
generated=2026-12-07T00:00:00Z
scan_dirs=/etc /tmp
## SECTION: world_writable_files
/tmp/lab-world-writable.txt
/etc/lab-config.conf
count=2
## SECTION: suid_binaries
/usr/bin/lab-suid-tool
count=1
## SECTION: listening_ports
tcp 0.0.0.0:22 LISTEN 1234/sshd
tcp 127.0.0.1:8080 LISTEN 5678/python3
## SECTION: user_audit
uid0_accounts:
  root
login_shell_accounts:
  root /bin/bash
  akhil /bin/bash
sudo_group_members:
  akhil
total_accounts=12
## SECTION: sysctl_checks
net.ipv4.ip_forward=0 expected=0 PASS
net.ipv4.conf.all.accept_redirects=1 expected=0 FAIL
net.ipv4.tcp_syncookies=1 expected=1 PASS
## SECTION: summary
audit_complete=true
"""

SSH_SAMPLE = """## SECTION: meta
host=labhost
generated=2026-12-07T00:00:00Z
log=data/sample_auth.log
## SECTION: failed_ssh_by_ip
203.0.113.45 9
198.51.100.23 3
192.0.2.77 2
## SECTION: failed_ssh_by_user
root 6
admin 2
test 2
deploy 2
oracle 1
git 1
## SECTION: summary
total_failed=14
unique_source_ips=3
"""


def test_parse_sections_splits_on_headers():
    sections = parse_sections("## SECTION: a\none\n## SECTION: b\ntwo\nthree\n")
    assert sections == {"a": ["one"], "b": ["two", "three"]}


def test_parse_sections_ignores_preamble():
    sections = parse_sections("preamble line\n## SECTION: a\nx\n")
    assert sections == {"a": ["x"]}


def test_parse_linux_audit_world_writable_and_suid():
    parsed = parse_linux_audit(AUDIT_SAMPLE)
    assert parsed["world_writable_count"] == 2
    assert parsed["world_writable_files"] == ["/tmp/lab-world-writable.txt", "/etc/lab-config.conf"]
    assert parsed["suid_count"] == 1
    assert parsed["suid_binaries"] == ["/usr/bin/lab-suid-tool"]


def test_parse_linux_audit_listening_ports():
    parsed = parse_linux_audit(AUDIT_SAMPLE)
    assert len(parsed["listening_ports"]) == 2
    assert "22" in parsed["listening_ports"][0]


def test_parse_linux_audit_users():
    parsed = parse_linux_audit(AUDIT_SAMPLE)
    assert parsed["uid0_accounts"] == ["root"]
    assert parsed["login_shell_accounts"] == ["root /bin/bash", "akhil /bin/bash"]
    assert parsed["sudo_group_members"] == ["akhil"]
    assert parsed["total_accounts"] == 12


def test_parse_linux_audit_sysctl_pass_fail():
    parsed = parse_linux_audit(AUDIT_SAMPLE)
    assert parsed["sysctl_pass"] == 2
    assert parsed["sysctl_fail"] == 1
    failures = [c for c in parsed["sysctl_checks"] if c["verdict"] == "FAIL"]
    assert failures[0]["key"] == "net.ipv4.conf.all.accept_redirects"


def test_parse_linux_audit_empty_sections():
    parsed = parse_linux_audit("## SECTION: world_writable_files\ncount=0\n## SECTION: suid_binaries\ncount=0\n")
    assert parsed["world_writable_count"] == 0
    assert parsed["world_writable_files"] == []
    assert parsed["sysctl_pass"] == 0


def test_parse_ssh_failures_counts():
    parsed = parse_ssh_failures(SSH_SAMPLE)
    assert parsed["total_failed"] == 14
    assert parsed["unique_source_ips"] == 3
    assert parsed["log"] == "data/sample_auth.log"
    assert parsed["failed_by_ip"][0] == {"name": "203.0.113.45", "count": 9}
    assert parsed["failed_by_user"][0] == {"name": "root", "count": 6}


def test_parse_ssh_failures_empty_log():
    parsed = parse_ssh_failures("## SECTION: summary\ntotal_failed=0\nunique_source_ips=0\n")
    assert parsed["total_failed"] == 0
    assert parsed["failed_by_ip"] == []


def test_build_summary_combines_both():
    summary = build_summary(parse_linux_audit(AUDIT_SAMPLE), parse_ssh_failures(SSH_SAMPLE))
    assert summary["world_writable_count"] == 2
    assert summary["suid_count"] == 1
    assert summary["listening_port_count"] == 2
    assert summary["sysctl_fail"] == 1
    assert summary["sysctl_failures"] == ["net.ipv4.conf.all.accept_redirects"]
    assert summary["ssh_total_failed"] == 14
    assert summary["ssh_top_source_ip"] == {"name": "203.0.113.45", "count": 9}
