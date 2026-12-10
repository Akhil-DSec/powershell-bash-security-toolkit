"""Parsers for the Bash audit scripts' text output.

linux_audit.sh and ssh_failed_logons.sh emit plain text in sections
("## SECTION: <name>"). This module turns those sections into structured
data and builds a single JSON summary report. Pure Python, no third-party
dependencies.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SECTION_RE = re.compile(r"^## SECTION: (\S+)\s*$")


def parse_sections(text: str) -> dict[str, list[str]]:
    """Split sectioned script output into {section_name: [lines]}."""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.rstrip("\n")
        m = SECTION_RE.match(line)
        if m:
            current = m.group(1)
            sections[current] = []
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def _kv(line: str) -> tuple[str, str] | None:
    if "=" in line:
        k, v = line.split("=", 1)
        return k.strip(), v.strip()
    return None


def parse_linux_audit(text: str) -> dict:
    """Parse linux_audit.sh output into structured findings."""
    sections = parse_sections(text)
    result: dict = {
        "world_writable_files": [],
        "world_writable_count": 0,
        "suid_binaries": [],
        "suid_count": 0,
        "listening_ports": [],
        "uid0_accounts": [],
        "login_shell_accounts": [],
        "sudo_group_members": [],
        "total_accounts": None,
        "sysctl_checks": [],
        "sysctl_pass": 0,
        "sysctl_fail": 0,
    }

    for section, key, count_key in (
        ("world_writable_files", "world_writable_files", "world_writable_count"),
        ("suid_binaries", "suid_binaries", "suid_count"),
    ):
        for line in sections.get(section, []):
            kv = _kv(line)
            if kv and kv[0] == "count":
                result[count_key] = int(kv[1])
            elif line.strip():
                result[key].append(line.strip())

    for line in sections.get("listening_ports", []):
        if line.strip() and not line.startswith("ERROR"):
            result["listening_ports"].append(line.strip())

    user_section = sections.get("user_audit", [])
    subsection = None
    for line in user_section:
        if line == "uid0_accounts:":
            subsection = "uid0_accounts"
            continue
        if line == "login_shell_accounts:":
            subsection = "login_shell_accounts"
            continue
        if line == "sudo_group_members:":
            subsection = "sudo_group_members"
            continue
        kv = _kv(line)
        if kv and kv[0] == "total_accounts":
            result["total_accounts"] = int(kv[1])
            continue
        if subsection and line.startswith("  ") and line.strip() and "(no sudo group)" not in line:
            result[subsection].append(line.strip())

    for line in sections.get("sysctl_checks", []):
        m = re.match(r"^(\S+)=(\S+) expected=(\S+) (PASS|FAIL)$", line.strip())
        if m:
            key, actual, expected, verdict = m.groups()
            result["sysctl_checks"].append(
                {"key": key, "actual": actual, "expected": expected, "verdict": verdict}
            )
            if verdict == "PASS":
                result["sysctl_pass"] += 1
            else:
                result["sysctl_fail"] += 1

    return result


def parse_ssh_failures(text: str) -> dict:
    """Parse ssh_failed_logons.sh output into structured findings."""
    sections = parse_sections(text)
    result: dict = {
        "log": None,
        "failed_by_ip": [],
        "failed_by_user": [],
        "total_failed": 0,
        "unique_source_ips": 0,
    }
    for line in sections.get("meta", []):
        kv = _kv(line)
        if kv and kv[0] == "log":
            result["log"] = kv[1]
    for section, key in (
        ("failed_ssh_by_ip", "failed_by_ip"),
        ("failed_ssh_by_user", "failed_by_user"),
    ):
        for line in sections.get(section, []):
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                result[key].append({"name": parts[0], "count": int(parts[1])})
    for line in sections.get("summary", []):
        kv = _kv(line)
        if kv and kv[0] == "total_failed":
            result["total_failed"] = int(kv[1])
        if kv and kv[0] == "unique_source_ips":
            result["unique_source_ips"] = int(kv[1])
    return result


def build_summary(audit: dict, ssh: dict) -> dict:
    """Combine parsed audit + SSH findings into one report dict."""
    top_ip = ssh["failed_by_ip"][0] if ssh["failed_by_ip"] else None
    return {
        "world_writable_count": audit["world_writable_count"],
        "suid_count": audit["suid_count"],
        "listening_port_count": len(audit["listening_ports"]),
        "uid0_accounts": audit["uid0_accounts"],
        "total_accounts": audit["total_accounts"],
        "sysctl_pass": audit["sysctl_pass"],
        "sysctl_fail": audit["sysctl_fail"],
        "sysctl_failures": [c["key"] for c in audit["sysctl_checks"] if c["verdict"] == "FAIL"],
        "ssh_total_failed": ssh["total_failed"],
        "ssh_unique_source_ips": ssh["unique_source_ips"],
        "ssh_top_source_ip": top_ip,
        "ssh_failed_by_user": ssh["failed_by_user"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build a JSON summary from audit script outputs.")
    parser.add_argument("--audit", required=True, help="linux_audit.sh output file")
    parser.add_argument("--ssh", required=True, help="ssh_failed_logons.sh output file")
    parser.add_argument("--out", required=True, help="JSON report path")
    args = parser.parse_args(argv)

    audit = parse_linux_audit(Path(args.audit).read_text())
    ssh = parse_ssh_failures(Path(args.ssh).read_text())
    summary = build_summary(audit, ssh)
    Path(args.out).write_text(json.dumps(summary, indent=2) + "\n")

    print(f"World-writable files: {summary['world_writable_count']}")
    print(f"SUID binaries: {summary['suid_count']}")
    print(f"Listening ports: {summary['listening_port_count']}")
    print(f"sysctl: {summary['sysctl_pass']} PASS, {summary['sysctl_fail']} FAIL")
    print(f"Failed SSH logons: {summary['ssh_total_failed']} from {summary['ssh_unique_source_ips']} IPs")
    if summary["ssh_top_source_ip"]:
        print(f"Top source IP: {summary['ssh_top_source_ip']['name']} ({summary['ssh_top_source_ip']['count']} failures)")
    print(f"Summary written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
