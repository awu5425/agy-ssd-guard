'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {
  GUARD_VERSION,
  compactOversizedLogFile,
  isProcessAlive,
  loadConfig,
  resolveAntigravityRoot,
  resolveGuardDataDir,
  selectRunawayChildProcess,
} = require('./guard-core.cjs');

const ACTIVE_CONV_REFRESH_MS = 15_000;
const HOST_ALIVE_CHECK_MS = 30_000;
const ACTIVE_CONV_MAX_AGE_MS = 24 * 3600 * 1000;

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function queryHostAndChildren(explicitParentPid = 0) {
  if (process.platform === 'win32') {
    const psScript = explicitParentPid > 0
      ? `$lsPids = @(${explicitParentPid}); ` +
        `$procs = @(Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -in $lsPids } | ForEach-Object { ` +
        `[PSCustomObject]@{ pid = [int]$_.ProcessId; ppid = [int]$_.ParentProcessId; name = [string]$_.Name; ` +
        `creationMs = if ($_.CreationDate) { [int64]([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds() } else { 0 }; ` +
        `commandLine = [string]$_.CommandLine } }); ` +
        `[PSCustomObject]@{ lsPids = $lsPids; children = $procs } | ConvertTo-Json -Depth 4 -Compress`
      : `$ls = @(Get-CimInstance Win32_Process -Filter "Name='language_server.exe'"); ` +
        `$lsPids = @($ls | ForEach-Object { [int]$_.ProcessId }); ` +
        `$procs = if ($lsPids.Count -gt 0) { @(Get-CimInstance Win32_Process | Where-Object { $_.ParentProcessId -in $lsPids } | ForEach-Object { ` +
        `[PSCustomObject]@{ pid = [int]$_.ProcessId; ppid = [int]$_.ParentProcessId; name = [string]$_.Name; ` +
        `creationMs = if ($_.CreationDate) { [int64]([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds() } else { 0 }; ` +
        `commandLine = [string]$_.CommandLine } }) } else { @() }; ` +
        `[PSCustomObject]@{ lsPids = $lsPids; children = $procs } | ConvertTo-Json -Depth 4 -Compress`;
    try {
      const out = execFileSync(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-Command', psScript],
        { encoding: 'utf8', timeout: 8000, windowsHide: true }
      ).trim();
      if (!out) return { lsPids: [], children: [] };
      const parsed = JSON.parse(out);
      const rawLs = parsed.lsPids;
      const rawCh = parsed.children;
      return {
        lsPids: Array.isArray(rawLs) ? rawLs : (rawLs ? [rawLs] : []),
        children: Array.isArray(rawCh) ? rawCh : (rawCh ? [rawCh] : []),
      };
    } catch {
      return { lsPids: [], children: [] };
    }
  }

  // POSIX fallback (macOS / Linux)
  try {
    const out = execFileSync('ps', ['-eo', 'pid=,ppid=,comm=,args='], {
      encoding: 'utf8',
      timeout: 5000,
    });
    const rows = out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const m = line.match(/^(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/);
        if (!m) return null;
        return {
          pid: Number(m[1]),
          ppid: Number(m[2]),
          name: path.basename(m[3]),
          creationMs: 0,
          commandLine: m[4] || m[3],
        };
      })
      .filter(Boolean);
    const lsPids = explicitParentPid > 0
      ? [explicitParentPid]
      : rows.filter((r) => r.name.includes('language_server')).map((r) => r.pid);
    const lsSet = new Set(lsPids);
    return {
      lsPids,
      children: rows.filter((r) => lsSet.has(r.ppid)),
    };
  } catch {
    return { lsPids: [], children: [] };
  }
}

function killProcessTree(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (process.platform === 'win32') {
    try {
      execFileSync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], {
        stdio: 'ignore',
        timeout: 6000,
        windowsHide: true,
      });
      return true;
    } catch {
      return !isProcessAlive(pid);
    }
  }
  try {
    process.kill(-pid, 'SIGKILL');
    return true;
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
      return true;
    } catch {
      return !isProcessAlive(pid);
    }
  }
}

function extractCommandHintFromTranscript(convDir, taskLogName) {
  const m = String(taskLogName).match(/^task-(\d+)\.log$/i);
  if (!m) return '';
  const stepIdx = Number(m[1]);
  const transcriptPath = path.join(convDir, '.system_generated', 'logs', 'transcript.jsonl');
  try {
    if (!fs.existsSync(transcriptPath)) return '';
    const st = fs.statSync(transcriptPath);
    // Read at most the tail 256 KB of transcript.jsonl to keep memory and I/O minimal
    const readBytes = Math.min(st.size, 256 * 1024);
    const fd = fs.openSync(transcriptPath, 'r');
    let chunk;
    try {
      const buf = Buffer.allocUnsafe(readBytes);
      const n = fs.readSync(fd, buf, 0, readBytes, Math.max(0, st.size - readBytes));
      chunk = buf.subarray(0, n).toString('utf8');
    } finally {
      fs.closeSync(fd);
    }
    const needle = `"task-${stepIdx}"`;
    for (const line of chunk.split(/\r?\n/).reverse()) {
      if (!line.includes('CommandLine') && !line.includes(needle)) continue;
      const cmdMatch = line.match(/"CommandLine"\s*:\s*"((?:[^"\\]|\\.)*)"/);
      if (cmdMatch) {
        const decoded = JSON.parse(`"${cmdMatch[1]}"`);
        const firstLine = decoded.split(/\r?\n/).map((s) => s.trim()).find((s) => s.length >= 8);
        if (firstLine) return firstLine.slice(0, 48);
      }
    }
  } catch {
    // optional hint only
  }
  return '';
}

async function runDaemon() {
  const env = process.env;
  const agRoot = resolveAntigravityRoot(env);
  const brainDir = path.join(agRoot, 'brain');
  const dataDir = resolveGuardDataDir(env);
  const pidPath = path.join(dataDir, 'watchdog.pid.json');
  const configPath = path.join(dataDir, 'config.json');
  const incidentsPath = path.join(dataDir, 'incidents.jsonl');
  const explicitParentPid = Number(env.AGY_SSD_GUARD_PARENT_PID || 0);
  const standalone = env.AGY_SSD_GUARD_STANDALONE === '1';

  fs.mkdirSync(dataDir, { recursive: true });
  fs.writeFileSync(
    pidPath,
    JSON.stringify({
      pid: process.pid,
      version: GUARD_VERSION,
      startedAt: new Date().toISOString(),
      agRoot,
      dataDir,
    }),
    'utf8'
  );

  const cleanupPidFile = () => {
    try {
      const cur = JSON.parse(fs.readFileSync(pidPath, 'utf8'));
      if (cur?.pid === process.pid) fs.unlinkSync(pidPath);
    } catch {
      // ignore
    }
  };
  process.on('SIGTERM', () => { cleanupPidFile(); process.exit(0); });
  process.on('SIGINT', () => { cleanupPidFile(); process.exit(0); });
  process.on('exit', cleanupPidFile);

  let cfg = loadConfig(env);
  let cfgMtimeMs = -1;
  const refreshConfigIfChanged = () => {
    try {
      const st = fs.statSync(configPath);
      if (st.mtimeMs !== cfgMtimeMs) {
        cfgMtimeMs = st.mtimeMs;
        cfg = loadConfig(env);
      }
    } catch {
      if (cfgMtimeMs !== 0) {
        cfgMtimeMs = 0;
        cfg = loadConfig(env);
      }
    }
  };

  let activeTaskDirs = [];
  let lastConvRefreshMs = 0;
  let lastHostCheckMs = Date.now();
  let cachedHostPid = explicitParentPid > 0 ? explicitParentPid : 0;
  // In-memory state only (zero disk writes during healthy operation)
  const logStates = new Map();

  const refreshActiveTaskDirs = (now) => {
    lastConvRefreshMs = now;
    const dirs = [];
    let convIds;
    try {
      convIds = fs.readdirSync(brainDir);
    } catch {
      activeTaskDirs = [];
      return;
    }
    for (const convId of convIds) {
      const convDir = path.join(brainDir, convId);
      const tasksDir = path.join(convDir, '.system_generated', 'tasks');
      try {
        const st = fs.statSync(tasksDir);
        if (st.isDirectory() && now - st.mtimeMs <= ACTIVE_CONV_MAX_AGE_MS) {
          dirs.push({ convId, convDir, tasksDir });
        }
      } catch {
        // most older conversations have no recent tasks directory
      }
    }
    activeTaskDirs = dirs;
  };

  while (true) {
    const now = Date.now();
    refreshConfigIfChanged();

    // Zero-subprocess host liveness check using cached PID + process.kill(pid, 0)
    if (!standalone && now - lastHostCheckMs >= HOST_ALIVE_CHECK_MS) {
      lastHostCheckMs = now;
      if (cachedHostPid > 0 && isProcessAlive(cachedHostPid)) {
        // still alive, 0 subprocesses spawned
      } else if (explicitParentPid > 0) {
        cleanupPidFile();
        process.exit(0);
      } else {
        const { lsPids } = queryHostAndChildren(0);
        const alivePid = lsPids.find((p) => isProcessAlive(p)) || 0;
        if (!alivePid) {
          cleanupPidFile();
          process.exit(0);
        }
        cachedHostPid = alivePid;
      }
    }

    if (cfg.enabled) {
      if (now - lastConvRefreshMs >= ACTIVE_CONV_REFRESH_MS || activeTaskDirs.length === 0) {
        refreshActiveTaskDirs(now);
      }

      const maxBytes = cfg.maxLogMB * 1024 * 1024;
      const hardBytes = cfg.hardCapMB * 1024 * 1024;

      for (const { convId, convDir, tasksDir } of activeTaskDirs) {
        let files;
        try {
          files = fs.readdirSync(tasksDir);
        } catch {
          continue;
        }
        for (const name of files) {
          if (!/^task-\d+\.log$/i.test(name)) continue;
          const logPath = path.join(tasksDir, name);
          let st;
          try {
            st = fs.statSync(logPath);
          } catch {
            continue;
          }
          if (!st.isFile()) continue;

          const prev = logStates.get(logPath);
          if (!prev) {
            // Immediate hard-cap trigger if a brand-new active file already blew past hardCapMB in <3s
            const immediateHardBreach = st.size >= hardBytes && now - st.mtimeMs <= 8000;
            logStates.set(logPath, {
              prevMtimeMs: st.mtimeMs,
              prevSize: st.size,
              compactedMtimeMs: 0,
            });
            if (!immediateHardBreach) continue;
          }

          const state = logStates.get(logPath);
          if (state.compactedMtimeMs === st.mtimeMs) continue;

          const mtimeAdvanced = st.mtimeMs > state.prevMtimeMs;
          const hardBreach = st.size >= hardBytes && now - st.mtimeMs <= 8000;
          state.prevMtimeMs = st.mtimeMs;
          state.prevSize = st.size;

          if ((st.size >= maxBytes && mtimeAdvanced) || hardBreach) {
            const peakMB = Number((st.size / (1024 * 1024)).toFixed(2));
            const logBirthMs = st.birthtimeMs || st.ctimeMs || st.mtimeMs;
            const hint = extractCommandHintFromTranscript(convDir, name);
            const { lsPids, children } = queryHostAndChildren(explicitParentPid);
            if (!cachedHostPid && lsPids.length > 0) cachedHostPid = lsPids[0];

            const target = selectRunawayChildProcess(children, logBirthMs, hint);
            let killed = false;
            if (target) {
              killed = killProcessTree(target.pid);
            }

            // Wait for language_server to observe pipe EOF and complete final DONE flush before compacting
            await sleepMs(1800);

            let compactRes = { compacted: false, originalBytes: st.size, finalBytes: st.size };
            try {
              compactRes = compactOversizedLogFile(logPath, {
                keepHeadKB: cfg.keepHeadKB,
                keepTailKB: cfg.keepTailKB,
                killedInfo: target ? `PID ${target.pid} (${target.name})` : 'no matching child shell found',
              });
              const afterSt = fs.statSync(logPath);
              state.compactedMtimeMs = afterSt.mtimeMs;
              state.prevMtimeMs = afterSt.mtimeMs;
              state.prevSize = afterSt.size;
            } catch {
              // ignore compaction error if file removed
            }

            // Append incident record (the ONLY disk write watchdog ever performs after startup)
            const incident = {
              ts: new Date().toISOString(),
              tsMs: Date.now(),
              conversationId: convId,
              logName: name,
              logPath,
              peakMB,
              thresholdMB: cfg.maxLogMB,
              killedPid: target?.pid || null,
              killedName: target?.name || null,
              killSucceeded: killed,
              compacted: compactRes.compacted,
              finalKB: Math.round(compactRes.finalBytes / 1024),
            };
            try {
              fs.appendFileSync(incidentsPath, `${JSON.stringify(incident)}\n`, 'utf8');
            } catch {
              // ignore
            }
          }
        }
      }
    }

    await sleepMs(Math.max(500, cfg.pollIntervalMs || 3000));
  }
}

runDaemon().catch(() => {
  process.exit(1);
});
