# AGY SSD Write-Amplification Guardrails

Antigravity's background task logger (`LogProgress`) overwrites `brain/<id>/.system_generated/tasks/task-*.log` with the entire accumulated stdout/stderr buffer every ~1 second while a background command runs. To prevent quadratic SSD wear:

1. **Daemon & Long-Running Commands (`IsDaemon: true`)**: Always redirect stdout and stderr to a separate file or null sink (e.g., `*> "$env:TEMP\my-daemon.log"` or `Start-Process -RedirectStandardOutput ...`) and inspect tail lines on demand. Never leave an unredirected daemon attached to `run_command` pipes.
2. **Unbounded Streams**: Never run unbounded follow commands (`adb logcat` without `-d`/`-t`, `docker/kubectl logs -f`, `tail -f`, `Get-Content -Wait`) without redirecting output to a file.
3. **High-Output Searches & Checks**: Prefer `agy-fast` (`batch_search` / `run_checks`) or cap stdout volume on noisy commands. If `agy-ssd-guard` warns that an active `task-*.log` has exceeded the warning threshold, immediately terminate or redirect the task via `manage_task(Action: "kill")`.
