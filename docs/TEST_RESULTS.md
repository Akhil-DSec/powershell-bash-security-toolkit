# Test Results — PowerShell & Bash Security Toolkit

Verified 2026-12-10 on this Linux VM (Ubuntu 24.04, Python 3.12.3).
All data synthetic / lab only. Nothing here ran against a production host.

## pytest: 27 passed, 0 failed (5.73 s)

| Suite | Tests | What it proves |
|---|---|---|
| `tests/test_parsers.py` | 10 | `src/toolkit_report.py` parses audit + SSH output, counts, sysctl PASS/FAIL, top source IP |
| `tests/test_bash_scripts.py` | 8 | Bash scripts execute for real against synthetic fixtures; `run_all.sh` produces `reports/summary.json` |
| `tests/test_powershell.py` | 9 | All 4 `.ps1` files parse with zero syntax errors under PowerShell 7.5.4; Windows-only guards fire; IOC checker executes for real |

## Bash scripts — executed on this VM (real output)

`scripts/bash/run_all.sh --auth-log data/sample_auth.log`
produced `reports/linux_audit.txt`, `reports/ssh_failed_logons.txt`,
`reports/summary.json`:

| Check | Result on this VM |
|---|---|
| World-writable files (`/etc /usr/bin /home /tmp`) | 0 |
| SUID binaries | 11 — all standard Ubuntu setuid tools (`passwd`, `sudo`, `su`, `mount`, `umount`, `chfn`, `chsh`, `gpasswd`, `newgrp`, `newuidmap`, `newgidmap`) |
| Listening TCP ports (`ss -tlnp`) | 0 — `ss` confirms no TCP listeners on this VM |
| UID 0 accounts | `root` only |
| Total accounts in `/etc/passwd` | 22 |
| sysctl | 4 PASS, 4 FAIL — FAIL: `net.ipv4.conf.all.accept_redirects`, `net.ipv4.conf.all.send_redirects`, `net.ipv4.conf.default.accept_redirects`, `net.ipv4.conf.all.log_martians` |
| Failed SSH logons (synthetic `data/sample_auth.log`) | 14 failed from 3 IPs; top source `203.0.113.45` (9); most targeted user `root` (6). The 1 successful login in the sample was correctly excluded. |

Fixture tests also verified detection works: a synthetic directory with a
world-writable file (`0666`) and a SUID file (`4755`) was found by
`linux_audit.sh`, and an empty log produced `total_failed=0`.

## PowerShell — what ran, and what did not

PowerShell 7.5.4 was installed on this VM from the official GitHub release
tarball (`powershell-7.5.4-linux-x64.tar.gz`, extracted to
`~/.local/share/pwsh`, verified with `pwsh --version`). The apt-based
install via the Microsoft package stalled awaiting a confirmation prompt
in this VM, so the tarball install was used instead.

### Executed for real under pwsh 7.5.4 on this VM

`Test-QuickIOC.ps1` — the only script in this repo that uses only
cross-platform cmdlets (`Get-FileHash` + core language):

| Check | Result |
|---|---|
| Empty file SHA-256 `e3b0c442…2b855` (in synthetic list) | KNOWN-BAD, exit 1 |
| IP `203.0.113.45` + domain `malicious.example` (in synthetic list) | KNOWN-BAD × 2, exit 1 |
| Clean file + IP `10.0.0.5` + domain `clean.example` | NOT-IN-LIST, exit 0 |

### Syntax-validated only — NOT executed on this VM

| Script | Cmdlets that do not exist on PowerShell 7 for Linux |
|---|---|
| `Get-EventLogTriage.ps1` | `Get-WinEvent` |
| `Get-LocalAccountAudit.ps1` | `Get-LocalUser`, `Get-LocalGroupMember` |
| `Get-ListeningPortInventory.ps1` | `Get-NetTCPConnection` |

All four `.ps1` files were parsed by PowerShell's own parser
(`[System.Management.Automation.Language.Parser]::ParseFile`) with
**0 syntax errors**. Each Windows-only script was also executed under pwsh
on this VM to verify its guard: it exits **2** with a stderr message naming
the missing Windows cmdlet (`requires Windows: Get-WinEvent …`). No
Windows-only cmdlet was executed here, and none is claimed to have been.

## Issues found in testing (and fixed)

| Issue | Fix |
|---|---|
| `Write-Error` + `$ErrorActionPreference = 'Stop'` turned the guard into a terminating error, so `exit 2` never ran and pwsh exited 1 | Guards now write to stderr via `[Console]::Error.WriteLine()` and then `exit 2` |
| `pwsh -Command "& 'script.ps1'"` flattens any non-zero script exit code to 1, so the guard test could not see exit 2 | Tests invoke scripts with `pwsh -File`, which propagates the real exit code |
| `sudo_group_members` printed an empty line when the sudo group has no members | Empty lines filtered out in `linux_audit.sh` |

## What was NOT verified here

- The three Windows-only scripts have never run against a real Windows
  event log, local SAM, or TCP stack. They need a Windows host with
  PowerShell 5.1 or 7 and the relevant logs enabled (notably PowerShell
  ScriptBlock logging, event 4104, which is off by default).
- The known-bad list in `data/known_bad_iocs.txt` is invented lab data,
  not threat intelligence. A real deployment would feed it from a TI
  source and hash-check files against a real hash database.
- `linux_audit.sh` scans `/etc /usr/bin /home /tmp` by default, not the
  whole filesystem; use `--scan-dirs "/"` for a full scan.
