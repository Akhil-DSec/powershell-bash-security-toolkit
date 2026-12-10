"""Generate docs/architecture.png with matplotlib (no other dependencies)."""

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch

fig, ax = plt.subplots(figsize=(12, 7))
ax.set_xlim(0, 12)
ax.set_ylim(0, 7)
ax.axis("off")
fig.patch.set_facecolor("white")
ax.set_facecolor("white")


def box(x, y, w, h, title, lines, face="#eef3fb", edge="#2f5597", title_size=11):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.12",
                                facecolor=face, edgecolor=edge, linewidth=1.5))
    ax.text(x + w / 2, y + h - 0.35, title, ha="center", va="top",
            fontsize=title_size, fontweight="bold", color="#1f3864")
    ax.text(x + w / 2, y + h - 0.85, "\n".join(lines), ha="center", va="top",
            fontsize=9.5, color="#222222")


def arrow(x1, y1, x2, y2, label=""):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>",
                                 mutation_scale=14, color="#2f5597", linewidth=1.5))
    if label:
        ax.text((x1 + x2) / 2, (y1 + y2) / 2 + 0.18, label, ha="center",
                fontsize=8.5, color="#2f5597", style="italic")


ax.text(6, 6.75, "PowerShell & Bash Security Toolkit — pipeline", ha="center",
        fontsize=15, fontweight="bold", color="#1f3864")

# Windows side
box(0.3, 3.6, 3.4, 2.5, "Windows host", [
    "Get-EventLogTriage.ps1",
    "  4625 / 7045 / 4698 / 4104",
    "Get-LocalAccountAudit.ps1",
    "Get-ListeningPortInventory.ps1",
    "Test-QuickIOC.ps1  (also Linux)",
], face="#fdf2e9", edge="#b9770e")
ax.text(2.0, 3.35, "Windows only — not run on this VM", ha="center",
        fontsize=8.5, color="#b9770e", style="italic")

# Linux side
box(0.3, 0.5, 3.4, 2.5, "Linux host", [
    "linux_audit.sh",
    "  world-writable / SUID / ports",
    "  users / sysctl",
    "ssh_failed_logons.sh",
    "  auth.log-style input",
], face="#eafaf1", edge="#1e8449")
ax.text(2.0, 0.25, "Executed on this VM — real output", ha="center",
        fontsize=8.5, color="#1e8449", style="italic")

# Outputs
box(4.9, 3.6, 3.0, 2.5, "Findings (JSON)", [
    "event-triage-*.json",
    "local-account-audit-*.json",
    "listening-ports-*.json",
    "IOC verdicts",
], face="#f4f4f4", edge="#555555")
box(4.9, 0.5, 3.0, 2.5, "Audit output (text)", [
    "linux_audit.txt",
    "ssh_failed_logons.txt",
    "sectioned, machine-parseable",
], face="#f4f4f4", edge="#555555")

# Parser + report
box(9.0, 1.6, 2.7, 3.4, "Python", [
    "src/toolkit_report.py",
    "",
    "parses the Linux text outputs",
    "builds one summary",
    "",
    "reports/summary.json",
], face="#eef3fb", edge="#2f5597")

arrow(3.7, 5.2, 4.9, 5.2)
arrow(3.7, 1.7, 4.9, 1.7)
arrow(7.9, 1.7, 9.0, 2.6, "parse")

ax.text(6, 0.05, "All data synthetic / lab only.  •  27 pytest tests, all passing on this VM.",
        ha="center", fontsize=9, color="#555555")

plt.tight_layout()
plt.savefig("docs/architecture.png", dpi=150, bbox_inches="tight")
print("wrote docs/architecture.png")
