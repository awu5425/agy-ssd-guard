# Changelog

All notable changes to `agy-ssd-guard` are documented in this file.

## [0.3.1] - 2026-12-15

### Confirmed Fixed Upstream (`Antigravity v2.41.1`)
- Verified on Windows 11 (`Antigravity v2.41.1`) with a `6.006 MB` burst + 6 heartbeat ticks (`task-916.log`): per-tick writes dropped to a `0.156 MB` baseline (with occasional `1.6–2.3 MB` background checkpoint spikes unrelated to log size, **0 full-file rewrites**, `1.85x` total vs `6.75x–8x+` on `v2.40.0`). Users upgraded to `v2.41.1+` can safely uninstall `agy-ssd-guard`.

### Fixed & Improved
- **Noise-resistant per-tick median upgrade probe (`src/upgrade-probe.cjs` & `classifyProbeResult`)**: Increased probe burst from `2.0 MB` to `4.0 MB` and added per-tick median + full-rewrite tick counting so background `.pb` checkpoint flushes in busy long conversations no longer skew `v2.41.1+` into `INCONCLUSIVE` instead of `VERDICT=FIXED`.
- **macOS POSIX `ps` & CI compatibility (`8d0d021`)**: Added `parsePosixPsOutput()` supporting space-containing `.app` paths and login shell prefixes (`-zsh`), and fixed Test 6 macOS `/bin/sh` tail-call `exec` optimization.

## [0.3.0] - 2026-12-15

### Added
- **Unbounded recursive search gate (`PreToolUse`)**: Blocks unredirected, byte-unbounded `rg`, `grep -r`/`-R`, `git grep`, `findstr /s`, and recursive `Select-String`/`sls` searches that can hit 245 MB single-line minified JSON files and trigger GB/s `LogProgress` rewrites. Explains why line-count caps (`head -n` / `Select-Object -First`) are insufficient on single-line minified bundles, while safely allowing byte/column-capped pipelines, quoted search strings inside non-search commands (e.g., `git commit -m`), and filename-only flags (`-l`/`-c`/`/m`/`-Quiet`).
- **Intentional background launch gate (`PreToolUse`)**: Blocks unredirected `run_command` calls with `WaitMsBeforeAsync <= 1000` (while automatically exempting `agy-ssd-guard`'s own `upgrade-probe.cjs` / `hook-entry.cjs` commands).
- **Read-only audit & safe stale-log cleanup CLI**: Added `--audit` (`-Audit`) and `--clean-stale` (`-CleanStale`, dry-run by default; requires `--apply` / `-Apply`) strictly restricted to inactive regular files matching `^task-\d+\.log$` under `.system_generated/tasks/`, never touching `conversations/*.db`, `state.vscdb`, `transcript.jsonl`, or symlinks.
- **Tiered `PreInvocation` warnings with `GB/hr` burn estimate**: Upgraded active bloat alerts to follow a `2/5/10/20/32/50/100/250/500/1024 MB` severity ladder anchored at `warnLogMB` with estimated `GB/hr` disk write rate.
- **Full Antigravity plugin packaging & `/agy-ssd-guard` skill**: Added `$schema`, `version`, `author`, `license`, `keywords`, and `suggestedPrompts` to `plugin.json` for direct `agy plugin install`, plus `skills/agy-ssd-guard/SKILL.md`.
- **Cross-platform CI**: Added `.github/workflows/ci.yml` testing Node 20 & 22 across Ubuntu, macOS, and Windows.

### Acknowledgements
- Credited [Google AI Developers Forum #208954](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954) for the original root-cause forensic investigation.
- Credited [Eric Rolph (`eric-rolph/antigravity-ssd-guard`, MIT)](https://github.com/eric-rolph/antigravity-ssd-guard) for design inspiration behind `v0.3.0`'s search/background gates, `GB/hr` alert framing, audit/cleanup CLI, and plugin packaging.

## [0.2.0] - 2026-12-14

### Added
- Initial public release of the 3+1 layer active defense: `PreToolUse` daemon/stream gate, `PreInvocation` active-log warning + `0.2 ms` `language_server` binary fingerprint upgrade auto-probe (`src/upgrade-probe.cjs`), zero-idle-write detached watchdog circuit breaker (`src/watchdog-daemon.cjs` with Windows `Win32_Process.Create` detachment and `head + tail` log compaction), optional RAMDisk NTFS Junction routing, and cross-platform install/uninstall scripts.
