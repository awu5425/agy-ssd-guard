# AGY SSD Write-Amplification Guardrails

Antigravity's background task logger (`LogProgress`) overwrites `brain/<id>/.system_generated/tasks/task-*.log` with the entire accumulated stdout/stderr buffer every ~1 second while a background command runs. To prevent quadratic SSD wear:

1. **Daemon & Intentional Background Commands (`IsDaemon: true` or `WaitMsBeforeAsync <= 1000`)**: Always redirect stdout and stderr to a separate file or null sink (e.g., `*> "$env:TEMP\my-daemon.log"` or `> bg.log 2>&1` or `Start-Process -RedirectStandardOutput ...`) and inspect tail lines on demand.
2. **Unbounded Streams**: Never run unbounded follow commands (`adb logcat` without `-d`/`-t`, `docker/kubectl/podman logs -f`, `tail -f`, `Get-Content -Wait`) without redirecting output to a file.
3. **Unbounded Recursive Searches (Single-Line Minified JSON Trap)**: Always pass byte/column caps on recursive text searches—for example `rg --max-columns 300 --max-columns-preview --max-filesize 2M`, `-l`/`-c`, `| head -c 65536`, or `ForEach-Object { $_.Line.Substring(0, 120) }`. Never rely solely on `head -n` or `Select-Object -First`, because a single 245 MB minified JSON/JS line passes through unchanged and triggers GB/s rewrites.
4. **Active Bloat Warnings**: If `agy-ssd-guard` warns that an active `task-*.log` has exceeded `warnLogMB`, immediately terminate or redirect the task via `manage_task(Action: "kill")`.
