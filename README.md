# `agy-ssd-guard`

**Zero-dependency, zero-binary-patch 3+1 layer active defense against Google Antigravity's background `task-*.log` $O(N^2)$ SSD write amplification.**

[![CI](https://github.com/awu5425/agy-ssd-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/awu5425/agy-ssd-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/Node.js-%3E%3D20-green.svg)](https://nodejs.org/)

[简体中文](README.zh-CN.md)

> **Status Update (2026-12-15): Confirmed fixed in Google Antigravity `v2.41.1`!**
> Live `6.006 MB` + 6-tick verification on `Antigravity v2.41.1` (`Windows 11`) recorded `INITIAL_DELTA_MB=6.537` and tick deltas of `+0.156 / +0.156 / +0.156 / +2.286 / +1.628 / +0.156 MB` (`1.85x` total, **0 full-buffer rewrites** vs `6.75x–8x+` on `v2.40.0`).
> - If you are on **`Antigravity v2.41.1+`**, you can safely uninstall `agy-ssd-guard` (`.\scripts\install.ps1 -Uninstall` or `./scripts/install.sh --uninstall`).
> - If you are still on **`<= v2.40.0`** (or another unpatched build/CLI), keep `agy-ssd-guard` active until you upgrade.

![Benchmark](assets/x-cover-ssd-write-amp.jpg)

---

## Why This Exists (Confirmed Real Bug in Antigravity `v2.40.0` & Earlier)

When a background `run_command` runs in **Google Antigravity**, `language_server` accumulates the child process's stdout/stderr in memory and polls it roughly every second. Whenever new bytes arrive, it **overwrites the entire `brain/<session-id>/.system_generated/tasks/task-*.log` file from byte 0** instead of appending incrementally (`O_APPEND`) or capping log growth.

This is a genuine, severe $O(N^2)$ write-amplification defect—once a background build, dev server, `\r` progress bar, or streaming command pushes a log into hundreds of megabytes or gigabytes, every subsequent tick rewrites the entire file from scratch.

### Live Verification on `Antigravity v2.40.0` (Windows 11)

Measuring `language_server.exe` (`WriteTransferCount`) directly during a live controlled run:

| Measurement | Payload / New Output | Actual `language_server.exe` Disk Writes | Notes |
| :--- | :--- | :--- | :--- |
| Controlled 7.5s probe | `1.994 MB` once, then **5 × `13 B` (`65 B` total)** | **`16.629 MB`** (`+2.495`, `+2.620`, `+2.526`, `+4.019`, `+2.432`, `+2.538 MB`) | Renderer read bytes stayed flat (`39.21 MB`), confirming true disk rewrites rather than IPC traffic |
| Automated `upgrade-probe.cjs` | `2.000 MB` + 5 heartbeat ticks | **`13.501 MB`** (**`6.75x`** amplification) | `initialDeltaMB: 2.407`, `ticksDeltaMB: 11.095` → `VERDICT=STILL_AFFECTED` |

### Why Naive Workarounds Fail

- **Periodically truncating an active `task-*.log` does not help**: `language_server` keeps the full buffer in RAM and rewrites the whole thing 1 second later as long as the child process is alive.
- **Moving `.gemini` to `D:` via junction often does nothing**: On single-NVMe laptops/desktops where `C:` and `D:` are partitions on the same physical SSD (`Disk 0`), moving partitions saves **0%** flash wear.

---

## 3+1 Layer Architecture

![Architecture](assets/x-architecture-3plus1.jpg)

Uses only official Antigravity customization hooks (`plugin.json`, `hooks.json`, `rules/AGENTS.md`) and pure Node.js built-in modules (`node:fs`, `node:child_process`, `node:path`, `node:os`):

| Layer | Hook / Runtime | What It Does | Defaults |
| :--- | :--- | :--- | :--- |
| **Layer 1: Daemon, Background & Search Gate** | `PreToolUse` (`.*command.*`) | 1) Denies unredirected `IsDaemon: true` commands and `WaitMsBeforeAsync <= 1000` background launches.<br>2) Denies unbounded streams (`adb logcat` without `-d`/`-t`, `docker`/`kubectl`/`podman logs -f`, `tail -f`, `Get-Content -Wait`).<br>3) Denies unbounded recursive searches (`rg`, `grep -r`, `git grep`, `findstr /s`, recursive `Select-String`) lacking byte/column caps (`--max-columns`, `head -c`, `Substring`) — warning that line-count limits like `head -n` fail on single-line 245 MB minified JSON bundles. Ignores quoted strings, comparisons (`x > 0`), bare `2>&1`, and `agy-ssd-guard` self-commands. | Escape token: `# ssd-guard: allow` |
| **Layer 2: Tiered Warn & Upgrade Auto-Probe** | `PreInvocation` (`invocationNum == 0`) | 1) Fires debounced tiered warnings (`10 / 20 / 32 / 50 / 100+ MB` ladder anchored at `warnLogMB`) with estimated **GB/hr** SSD write burn rate when an active `task-*.log` grows.<br>2) Runs a `~0.2 ms` `fs.statSync` (`size:mtimeMs`) check on `language_server` binary; if Antigravity upgrades or hotfixes, auto-triggers a 1st-turn `2.0 MB + 5-tick` probe (`src/upgrade-probe.cjs`) with a 10-minute cooldown and writes `checked-version.json`. | `warnLogMB = 10`, `autoProbeOnUpgrade = true` |
| **Layer 3: Detached Watchdog Circuit Breaker** | `SessionStart` / `--ensure` (`watchdog-daemon.cjs`) | Polls active `task-*.log` metadata (`stat` only — **0 bytes written while idle**) every `3s` and auto-exits within `30s` after `language_server` exits. On Windows, detaches from short-lived `KILL_ON_JOB_CLOSE` Job Objects via `Win32_Process.Create`. When a file exceeds `maxLogMB` and keeps rewriting, kills **only the matching runaway shell child tree** (`MCP servers`, `sidecars`, and IDE are protected), waits `1.8s`, and compacts the file to head + banner + tail (`~512 KB`). | `maxLogMB = 32`, `hardCapMB = 96`, `pollIntervalMs = 3000`, keep `256 KB` head + `256 KB` tail |
| **Layer +1 (Optional): RAMDisk Routing** | `SessionStart` | If `ramdiskTasksDir` is configured (e.g. `R:\agy-tasks`), creates an unprivileged NTFS Junction (or symlink) from `<artifactDir>/.system_generated/tasks` to RAMDisk while keeping `conversations/*.db` safely on SSD. | Off (`ramdiskTasksDir = ""`) |

---

## Quick Start & Audit CLI

### Option 1: Antigravity CLI Plugin Install

```bash
agy plugin install https://github.com/awu5425/agy-ssd-guard
```

Also bundles the `/agy-ssd-guard` skill ([`skills/agy-ssd-guard/SKILL.md`](skills/agy-ssd-guard/SKILL.md)) for interactive status checks, task-log audits, stale log cleanup, and manual probe runs.

### Option 2: Windows (PowerShell 5.1+) — Installs Plugin & Starts Detached Watchdog

```powershell
git clone https://github.com/awu5425/agy-ssd-guard.git
cd agy-ssd-guard

# Install globally to ~/.gemini/config/plugins/agy-ssd-guard and start the watchdog
.\scripts\install.ps1

# Optional: custom thresholds or RAMDisk task routing
.\scripts\install.ps1 -WarnMB 10 -MaxMB 32 -HardCapMB 96 -RamdiskTasksDir "R:\agy-tasks"

# Check live watchdog PID, config, checked Antigravity version, and incident count
.\scripts\install.ps1 -Status

# Read-only audit across all conversations (sizes, active count, projected GB/hr)
.\scripts\install.ps1 -Audit

# Safe dry-run cleanup of stale inactive task-*.log files (>= 5 MB, > 24h old); add -Apply to delete
.\scripts\install.ps1 -CleanStale -MinMB 5 -OlderThanHours 24
```

### Option 3: macOS / Linux (Bash)

```bash
git clone https://github.com/awu5425/agy-ssd-guard.git
cd agy-ssd-guard

chmod +x scripts/install.sh
./scripts/install.sh

# Check status, read-only audit, or dry-run stale cleanup
./scripts/install.sh --status
./scripts/install.sh --audit
./scripts/install.sh --clean-stale --min-mb 5 --older-than-hours 24
```

> **Note**: Antigravity binds `hooks.json` when a conversation starts. Existing open conversations are immediately protected by the Layer 3 background watchdog; new conversations and subagents activate all 3 layers. `./scripts/install.ps1` (or `install.sh`) is recommended if you want the background watchdog started immediately on install.

---

## Configuration & Runtime State

Stored in `~/.gemini/antigravity/agy-ssd-guard/`:

- `config.json` — thresholds and flags:
  ```json
  {
    "enabled": true,
    "autoProbeOnUpgrade": true,
    "warnLogMB": 10,
    "maxLogMB": 32,
    "hardCapMB": 96,
    "pollIntervalMs": 3000,
    "activeWindowMs": 20000,
    "keepHeadKB": 256,
    "keepTailKB": 256,
    "ramdiskTasksDir": ""
  }
  ```
- `watchdog.pid.json` — current daemon PID and version.
- `checked-version.json` — last probed `Antigravity` version, `language_server` `size:mtimeMs` fingerprint, and amplification ratio.
- `incidents.jsonl` — written **only** when a runaway task triggers the circuit breaker.

---

## Automatic Sunset Once Google Fixes Upstream

`agy-ssd-guard` is meant to be a temporary user-space guardrail. Whenever Antigravity updates, Layer 2 detects the new `language_server` binary fingerprint and runs a 1st-turn 2 MB probe:

- If amplification drops below `2.2x` and tick delta `<= 2.0 MB`, the probe prints `VERDICT=FIXED` and the agent notifies you to uninstall cleanly:
  - **Windows**: `.\scripts\install.ps1 -Uninstall`
  - **macOS / Linux**: `./scripts/install.sh --uninstall`

---

## Platform Support Matrix

| Platform | Status | Notes |
| :--- | :--- | :--- |
| **Windows 11** | **Live-verified end-to-end** | Tested on `Antigravity v2.40.0`: `PreToolUse` denial, `0 B` idle watchdog writes (`~24 MB` RAM, `~0.52%` 1-core CPU), live `2.80 MB` runaway surgical kill (`6` MCP/sidecar processes untouched, log trimmed to `512.3 KB`), and simulated `2.39.0 -> 2.40.0` upgrade auto-probe. |
| **Linux** | Experimental | POSIX `ps` watchdog + `/proc/<pid>/io` `write_bytes` probe counter implemented; not yet live-tested on a Linux desktop host. |
| **macOS** | Experimental | Layers 1–3 (`PreToolUse`, `PreInvocation`, `ps`/`SIGKILL` watchdog, symlink RAMDisk routing) implemented; `upgrade-probe.cjs` reports `INCONCLUSIVE` on macOS (macOS exposes no unprivileged per-PID `write_bytes` counter in `/proc` or `ps`). |

---

## Host Quirks Discovered During Testing (`v2.40.0`)

1. **`PreInvocation` `metadata` Go panic**: Although Antigravity's `hooks.md` documents `systemMessage.metadata.user_markdown`, `Antigravity v2.40.0`'s `utils.scrubMessage` (`proto_utils.go:34`) panics with `type mismatch: cannot convert string to message` when `metadata` holds string values, silently dropping `injectSteps`. `agy-ssd-guard` strictly omits `metadata` and `terminationBehavior`.
2. **Short-lived Job Objects on Windows**: Hooks and `run_command` subprocesses run inside `KILL_ON_JOB_CLOSE` Job Objects, so `spawn(..., { detached: true })` is terminated immediately on return. `hook-entry.cjs` detaches the watchdog cleanly via `Win32_Process.Create`.
3. **Misleading root `version` file**: `<installDir>/version` stores Electron's version (`44.9.1`), not Antigravity's. Version detection reads `Antigravity.exe` `FileVersion` + `language_server.exe` `size:mtimeMs`.

---

## Tests

```bash
npm test
# or directly:
node --test tests/ssd-guard.test.cjs
```

All 16 isolated unit and integration tests run inside temporary directories without touching real `~/.gemini` state.

## Acknowledgements

- [Google AI Developers Forum #208954 (*Antigravity is about to kill my SSD*)](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954) for first documenting and forensically reporting the `LogProgress` full-buffer `task-*.log` overwrite defect.
- [Eric Rolph (`eric-rolph/antigravity-ssd-guard`, MIT)](https://github.com/eric-rolph/antigravity-ssd-guard) for his parallel community mitigation, which directly inspired `v0.3.0`'s unbounded recursive search / single-line minified JSON gate, `WaitMsBeforeAsync <= 1000` background launch gate, tiered `GB/hr` wear estimates, read-only audit / stale-log cleanup CLI, and native `plugin.json` packaging.

## License

[MIT](LICENSE)
