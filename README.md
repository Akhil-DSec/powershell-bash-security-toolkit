# PowerShell & Bash Security Toolkit

A cross-platform host triage toolkit: PowerShell scripts for the Windows
first-look (event-log triage, local account audit, listening-port
inventory, IOC checks) and Bash scripts for the Linux first-look
(world-writable files, SUID binaries, listening ports, failed SSH logons,
user and sysctl audit), with a Python parser that turns the Linux audit
output into a single JSON summary report.

**No real systems, no real incidents, no production data.** Every host,
user, IP, hash and event in this repo is invented for the lab. The
known-bad list in `data/known_bad_iocs.txt` is synthetic test data, not
threat intelligence.

## Architecture

![Toolkit pipeline](docs/architecture.png)

*Windows host → `.ps1` triage → JSON findings. Linux host → `.sh` audit →
text output → Python parser → `reports/summary.json`.*

## Script inventory

### PowerShell — `scripts/powershell/`

| Script | What it does |
|---|---|
| `Get-EventLogTriage.ps1` | Failed logons (4625), new service installs (7045), scheduled-task creation (4698), PowerShell ScriptBlock logging review (4104) for the last N hours, with top targeted users / source IPs and a JSON summary |
| `Get-LocalAccountAudit.ps1` | Every local account (enabled/disabled, password-never-expires), plus members of the local Administrators group |
| `Get-ListeningPortInventory.ps1` | Every listening TCP port with owning process name and path |
| `Test-QuickIOC.ps1` | SHA-256 hash of a file (`Get-FileHash`) and IP/domain checks against a supplied known-bad list; exit 1 on any match, 0 otherwise |

### Bash — `scripts/bash/`

| Script | What it does |
|---|---|
| `linux_audit.sh` | World-writable files, SUID binaries, listening ports (`ss`), UID 0 accounts, login-shell accounts, sudo members, 8 sysctl hardening checks |
| `ssh_failed_logons.sh` | Failed SSH logons from an auth.log-style file, by source IP and by user, with totals |
| `run_all.sh` | Runs both audits and builds `reports/summary.json` via the Python parser |

### Python — `src/`

| Module | What it does |
|---|---|
| `toolkit_report.py` | Parses the sectioned Bash output into structured data and builds the JSON summary report (`python -m src.toolkit_report --audit … --ssh … --out …`) |

## What was actually executed — and what was not

This is the point of the repo, so it is stated plainly:

| Ran on this Linux VM (Ubuntu 24.04) | Needs a Windows host |
|---|---|
| `linux_audit.sh` — real output, see below | `Get-EventLogTriage.ps1` — `Get-WinEvent` does not exist on PowerShell 7 for Linux |
| `ssh_failed_logons.sh` — real output on synthetic `data/sample_auth.log` | `Get-LocalAccountAudit.ps1` — `Get-LocalUser` / `Get-LocalGroupMember` are Windows-only |
| `run_all.sh` + `toolkit_report.py` — real `reports/summary.json` | `Get-ListeningPortInventory.ps1` — `Get-NetTCPConnection` is Windows-only |
| `Test-QuickIOC.ps1` — executed for real under PowerShell 7.5.4 on this VM (cross-platform cmdlets only) | — |
| All 4 `.ps1` files syntax-validated with PowerShell's own parser: 0 errors | No Windows-only cmdlet was executed here, and none is claimed to have been |

Each Windows-only script detects a non-Windows host and exits 2 with a
message naming the missing cmdlet, instead of failing obscurely. That
guard was itself tested on this VM.

## Verified lab results (2026-12-10)

**27 pytest tests passed, 0 failed** (5.73 s): 10 parser unit tests,
8 Bash integration tests (scripts executed for real against synthetic
fixtures), 9 PowerShell tests.

Linux audit on this VM (`scripts/bash/run_all.sh`):

| Check | Result |
|---|---|
| World-writable files (`/etc /usr/bin /home /tmp`) | 0 |
| SUID binaries | 11 — standard Ubuntu setuid tools (`passwd`, `sudo`, `su`, `mount`, `umount`, `chfn`, `chsh`, `gpasswd`, `newgrp`, `newuidmap`, `newgidmap`) |
| Listening TCP ports | 0 — `ss -tlnp` confirms no TCP listeners on this VM |
| UID 0 accounts | `root` only; 22 accounts total |
| sysctl | 4 PASS, 4 FAIL — FAIL: `accept_redirects`, `send_redirects`, `default accept_redirects`, `log_martians` |
| Failed SSH logons (synthetic sample log) | 14 failed from 3 IPs; top source `203.0.113.45` (9); most targeted user `root` (6); the 1 successful login correctly excluded |

PowerShell IOC checker on this VM (PowerShell 7.5.4, installed from the
official GitHub release tarball):

| Check | Result |
|---|---|
| Empty-file SHA-256 (in synthetic list) | KNOWN-BAD, exit 1 |
| IP `203.0.113.45` + domain `malicious.example` (in list) | KNOWN-BAD, exit 1 |
| Clean file, IP `10.0.0.5`, domain `clean.example` | NOT-IN-LIST, exit 0 |

Full detail, including the three issues found and fixed during testing,
is in `docs/TEST_RESULTS.md`. Raw outputs from the real run are in
`reports/`.

## Quick start

Linux:

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
./scripts/bash/run_all.sh            # uses /var/log/auth.log if readable,
                                     # else the synthetic data/sample_auth.log
.venv/bin/python -m pytest tests/    # 27 tests
```

Windows (PowerShell 5.1 or 7, run as Administrator for the Security log):

```powershell
.\scripts\powershell\Get-EventLogTriage.ps1 -Hours 24
.\scripts\powershell\Get-LocalAccountAudit.ps1
.\scripts\powershell\Get-ListeningPortInventory.ps1
.\scripts\powershell\Test-QuickIOC.ps1 -FilePath .\suspicious.exe -IPAddress 203.0.113.45
```

Individual Linux scripts:

```bash
./scripts/bash/linux_audit.sh --scan-dirs "/etc /usr/bin /home /tmp"
./scripts/bash/ssh_failed_logons.sh --log /var/log/auth.log
.venv/bin/python -m src.toolkit_report --audit reports/linux_audit.txt \
    --ssh reports/ssh_failed_logons.txt --out reports/summary.json
```

## Known limitations

- **The three Windows-only scripts have never run against a real Windows
  host.** They are written against documented cmdlets and their syntax is
  validated, but event IDs, property indexes, and output shapes need a
  live Windows run to confirm — notably ScriptBlock logging (4104), which
  is off by default and must be enabled via Group Policy first.
- **The known-bad list is invented lab data.** A real deployment feeds the
  IOC checker from a threat-intelligence source and checks file hashes
  against a real hash database; "NOT-IN-LIST" means "not in this list",
  not "safe".
- **Default Linux scan scope is `/etc /usr/bin /home /tmp`, not the whole
  filesystem.** Use `--scan-dirs "/"` for a full scan.
- **sysctl "expected" values are hardening defaults, not policy.** A host
  that legitimately forwards traffic (a router, a container host) will
  fail `ip_forward` on purpose; the report flags, the analyst decides.
- **No central collection.** Each script writes local output; shipping
  findings to a SIEM is out of scope for this toolkit.

## Project structure

```
scripts/powershell/   Get-EventLogTriage.ps1, Get-LocalAccountAudit.ps1,
                      Get-ListeningPortInventory.ps1, Test-QuickIOC.ps1
scripts/bash/         linux_audit.sh, ssh_failed_logons.sh, run_all.sh
scripts/make_diagram.py
src/                  toolkit_report.py (audit + SSH output parser)
tests/                27 pytest tests (parsers, Bash integration, PowerShell)
data/                 sample_auth.log, known_bad_iocs.txt (synthetic)
docs/                 architecture.png, TEST_RESULTS.md
reports/              linux_audit.txt, ssh_failed_logons.txt, summary.json
                      (real output from the run on this VM)
```

## License

MIT — see `LICENSE`. Author: Akhil Reddy <badeakhil.k@gmail.com>. Contact: akhil.cyg@gmail.com.
GitHub: https://github.com/Akhil-DSec/powershell-bash-security-toolkit
