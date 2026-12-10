"""PowerShell tests.

Two kinds, kept strictly separate:

1. Syntax validation — every .ps1 file is parsed by PowerShell's own
   parser (no execution). Runs only when pwsh is installed; otherwise
   the tests skip with an explicit reason.
2. IOC checker execution — Test-QuickIOC.ps1 is the one script in this
   repo that uses only cross-platform cmdlets (Get-FileHash + core
   language), so it is executed for real under pwsh on this Linux VM
   against synthetic data.

The three Windows-only scripts (Get-WinEvent, Get-LocalUser,
Get-NetTCPConnection) are deliberately NOT executed here: those cmdlets
do not exist on PowerShell 7 for Linux. Their syntax is validated, and
the README states plainly that they need a Windows host.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PS_DIR = ROOT / "scripts" / "powershell"

PWSH = shutil.which("pwsh")
pytestmark = pytest.mark.skipif(not PWSH, reason="pwsh not installed on this VM")

PS_SCRIPTS = sorted(PS_DIR.glob("*.ps1"))


def run_pwsh(script: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-Command", script, *args],
        capture_output=True, text=True, cwd=ROOT, timeout=120,
    )


def run_pwsh_file(script_path: Path, *args: str) -> subprocess.CompletedProcess:
    # -File (not -Command "& ..."): a script's `exit N` only propagates
    # its real code through -File; via the call operator pwsh flattens
    # any non-zero exit to 1.
    return subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", str(script_path), *args],
        capture_output=True, text=True, cwd=ROOT, timeout=120,
    )


def test_all_ps1_files_present():
    names = {p.name for p in PS_SCRIPTS}
    assert names == {
        "Get-EventLogTriage.ps1",
        "Get-LocalAccountAudit.ps1",
        "Get-ListeningPortInventory.ps1",
        "Test-QuickIOC.ps1",
    }


@pytest.mark.parametrize("script", PS_SCRIPTS, ids=[p.name for p in PS_SCRIPTS])
def test_ps1_parses_without_syntax_errors(script):
    # PowerShell's own parser: reports errors without executing anything.
    check = (
        "$errors = $null; $tokens = $null; "
        "[System.Management.Automation.Language.Parser]::ParseFile("
        f"'{script}', [ref]$tokens, [ref]$errors) | Out-Null; "
        "if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Output $_.Message }; exit 1 }"
    )
    result = run_pwsh(check)
    assert result.returncode == 0, f"{script.name} has syntax errors:\n{result.stdout}\n{result.stderr}"


def test_windows_only_scripts_decline_cleanly_on_linux():
    # The guard at the top of each Windows-only script must fire here:
    # exit code 2 with a message naming the missing Windows cmdlet.
    for name, cmdlet in (
        ("Get-EventLogTriage.ps1", "Get-WinEvent"),
        ("Get-LocalAccountAudit.ps1", "Get-LocalUser"),
        ("Get-ListeningPortInventory.ps1", "Get-NetTCPConnection"),
    ):
        result = run_pwsh_file(PS_DIR / name)
        assert result.returncode == 2, f"{name} should exit 2 on Linux, got {result.returncode}"
        assert "requires Windows" in result.stderr
        assert cmdlet in result.stderr


def test_quick_ioc_hashes_file_and_matches_known_bad(tmp_path):
    # The SHA-256 of the empty string is in the synthetic known-bad list.
    target = tmp_path / "empty.bin"
    target.write_bytes(b"")
    result = run_pwsh_file(
        PS_DIR / "Test-QuickIOC.ps1",
        "-FilePath", str(target),
        "-KnownBadList", str(ROOT / "data" / "known_bad_iocs.txt"),
    )
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in result.stdout.lower()
    assert "KNOWN-BAD" in result.stdout
    # A match exits 1 by design, so automation can branch on it.
    assert result.returncode == 1


def test_quick_ioc_clean_file_is_not_in_list(tmp_path):
    target = tmp_path / "clean.txt"
    target.write_text("synthetic lab content, not in any list\n")
    result = run_pwsh_file(
        PS_DIR / "Test-QuickIOC.ps1",
        "-FilePath", str(target),
        "-KnownBadList", str(ROOT / "data" / "known_bad_iocs.txt"),
    )
    assert "NOT-IN-LIST" in result.stdout
    assert result.returncode == 0


def test_quick_ioc_ip_and_domain_checks():
    result = run_pwsh_file(
        PS_DIR / "Test-QuickIOC.ps1",
        "-IPAddress", "203.0.113.45",
        "-Domain", "malicious.example",
        "-KnownBadList", str(ROOT / "data" / "known_bad_iocs.txt"),
    )
    assert result.stdout.count("KNOWN-BAD") == 2
    assert result.returncode == 1

    clean = run_pwsh_file(
        PS_DIR / "Test-QuickIOC.ps1",
        "-IPAddress", "10.0.0.5",
        "-Domain", "clean.example",
        "-KnownBadList", str(ROOT / "data" / "known_bad_iocs.txt"),
    )
    assert clean.stdout.count("NOT-IN-LIST") == 2
    assert clean.returncode == 0
