param(
    [switch]$Uninstall,
    [switch]$Status,
    [double]$WarnMB = 10,
    [double]$MaxMB = 32,
    [double]$HardCapMB = 96,
    [string]$RamdiskTasksDir = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$destPluginDir = Join-Path $env:USERPROFILE ".gemini\config\plugins\agy-ssd-guard"
$guardDataDir = Join-Path $env:USERPROFILE ".gemini\antigravity\agy-ssd-guard"
$hookEntry = Join-Path $destPluginDir "src\hook-entry.cjs"

if ($Status) {
    if (Test-Path $hookEntry) {
        & node $hookEntry --status
    } else {
        & node (Join-Path $repoRoot "src\hook-entry.cjs") --status
    }
    exit $LASTEXITCODE
}

if ($Uninstall) {
    if (Test-Path $hookEntry) {
        & node $hookEntry --stop | Out-Host
    } elseif (Test-Path (Join-Path $repoRoot "src\hook-entry.cjs")) {
        & node (Join-Path $repoRoot "src\hook-entry.cjs") --stop | Out-Host
    }
    if (Test-Path $destPluginDir) {
        Remove-Item -LiteralPath $destPluginDir -Recurse -Force
        Write-Output "Removed plugin directory: $destPluginDir"
    }
    exit 0
}

New-Item -ItemType Directory -Force -Path $destPluginDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $destPluginDir "src") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $destPluginDir "rules") | Out-Null
New-Item -ItemType Directory -Force -Path $guardDataDir | Out-Null

Copy-Item -LiteralPath (Join-Path $repoRoot "plugin.json") -Destination (Join-Path $destPluginDir "plugin.json") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "hooks.json") -Destination (Join-Path $destPluginDir "hooks.json") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination (Join-Path $destPluginDir "README.md") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "rules\AGENTS.md") -Destination (Join-Path $destPluginDir "rules\AGENTS.md") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "src\guard-core.cjs") -Destination (Join-Path $destPluginDir "src\guard-core.cjs") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "src\hook-entry.cjs") -Destination (Join-Path $destPluginDir "src\hook-entry.cjs") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "src\upgrade-probe.cjs") -Destination (Join-Path $destPluginDir "src\upgrade-probe.cjs") -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "src\watchdog-daemon.cjs") -Destination (Join-Path $destPluginDir "src\watchdog-daemon.cjs") -Force

$cfgObj = [ordered]@{
    enabled            = $true
    autoProbeOnUpgrade = $true
    warnLogMB          = $WarnMB
    maxLogMB           = $MaxMB
    hardCapMB          = $HardCapMB
    pollIntervalMs     = 3000
    activeWindowMs     = 20000
    keepHeadKB         = 256
    keepTailKB         = 256
    ramdiskTasksDir    = $RamdiskTasksDir
}
$cfgPath = Join-Path $guardDataDir "config.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($cfgPath, ($cfgObj | ConvertTo-Json -Depth 4), $utf8NoBom)

Write-Output "Installed agy-ssd-guard plugin to $destPluginDir"
& node $hookEntry --stop | Out-Null
& node $hookEntry --ensure
