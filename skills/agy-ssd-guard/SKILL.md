---
name: agy-ssd-guard
description: Check AGY SSD Guard watchdog status, run read-only disk bloat audits, dry-run or clean stale oversized task-*.log files, run the LogProgress upgrade probe, or cleanly uninstall once upstream Antigravity fixes O_APPEND. Triggers on "/agy-ssd-guard", "ssd audit", "task log bloat", "clean stale task logs", or "check if antigravity fixed ssd bug".
---

# AGY SSD Guard Operations (`/agy-ssd-guard`)

Use this skill when the user wants to inspect, audit, clean up, verify, or uninstall the temporary `agy-ssd-guard` SSD write-amplification defense.

Locate the active entry script (prefer the installed plugin path under `~/.gemini/config/plugins/agy-ssd-guard/src/`, falling back to local repo `src/`).

## 1. Check Watchdog & Baseline Status

- **Windows**: `node "$env:USERPROFILE\.gemini\config\plugins\agy-ssd-guard\src\hook-entry.cjs" --status` (or `.\scripts\install.ps1 -Status` in repo)
- **macOS / Linux**: `node ~/.gemini/config/plugins/agy-ssd-guard/src/hook-entry.cjs --status` (or `./scripts/install.sh --status`)

Reports live `watchdog-daemon.cjs` PID, `version`, active `config.json`, `checkedVersion` (`language_server` fingerprint + last probe verdict), and circuit-breaker `incidentCount`.

## 2. Read-Only Task-Log Audit

- `node "$env:USERPROFILE\.gemini\config\plugins\agy-ssd-guard\src\hook-entry.cjs" --audit` (or `.\scripts\install.ps1 -Audit` / `./scripts/install.sh --audit`)

Scans `~/.gemini/antigravity/brain/*/.system_generated/tasks/task-*.log` read-only and outputs JSON totals (`totalFiles`, `totalSizeMB`, size buckets `>=1/5/20 MB`, `activeCount`, and top 10 largest logs with projected `estGbPerHr`).

## 3. Clean Stale Oversized `task-*.log` Files (Safe Dry-Run Default)

Strictly targets **regular inactive files** matching `^task-\d+\.log$` inside `.system_generated/tasks/`. Never touches `conversations/*.db`, `state.vscdb`, `transcript.jsonl`, or symlinks.

- **Dry run first (default)**:
  - Windows: `.\scripts\install.ps1 -CleanStale -MinMB 5 -OlderThanHours 24` (or `node .../hook-entry.cjs --clean-stale --min-mb 5 --older-than-hours 24`)
  - macOS / Linux: `./scripts/install.sh --clean-stale --min-mb 5 --older-than-hours 24`
- **Apply deletion after reviewing dry-run output**: add `-Apply` (PowerShell) or `--apply` (Bash / Node).

## 4. Manual LogProgress Patch Verification Probe

To actively test whether the installed `language_server` still performs full-buffer rewrites:

```bash
node "$env:USERPROFILE\.gemini\config\plugins\agy-ssd-guard\src\upgrade-probe.cjs" --run-probe # ssd-guard: allow
```

Look for `VERDICT=FIXED` (safe to uninstall), `VERDICT=STILL_AFFECTED` (keep guard active), or `VERDICT=INCONCLUSIVE`.

## 5. Clean Uninstall Once Google Patches Upstream

- **Installed via `agy plugin install`**: `agy plugin uninstall agy-ssd-guard` (and stop daemon if running via `node .../hook-entry.cjs --stop`).
- **Windows script**: `.\scripts\install.ps1 -Uninstall`
- **macOS / Linux script**: `./scripts/install.sh --uninstall`
