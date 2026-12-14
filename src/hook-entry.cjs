'use strict';

const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {
  GUARD_VERSION,
  acquireAtomicLock,
  auditAllTaskLogs,
  checkUpgradeProbeNeeded,
  cleanStaleTaskLogs,
  computeAlertBucket,
  ensureRamdiskTasksJunction,
  estimateGbPerHour,
  evaluateRunCommand,
  isProcessAlive,
  loadConfig,
  readJsonQuiet,
  resolveAntigravityRoot,
  resolveGuardDataDir,
  scanConversationTaskLogs,
  writeJsonAtomic,
} = require('./guard-core.cjs');

function getWatchdogStatus(env = process.env) {
  const dataDir = resolveGuardDataDir(env);
  const pidPath = path.join(dataDir, 'watchdog.pid.json');
  const meta = readJsonQuiet(pidPath);
  const pid = Number(meta?.pid || 0);
  const alive = pid > 0 && isProcessAlive(pid);
  const incidentsPath = path.join(dataDir, 'incidents.jsonl');
  let incidentCount = 0;
  try {
    if (fs.existsSync(incidentsPath)) {
      const raw = fs.readFileSync(incidentsPath, 'utf8').trim();
      incidentCount = raw ? raw.split(/\r?\n/).filter(Boolean).length : 0;
    }
  } catch {
    // ignore
  }
  return {
    alive,
    pid: alive ? pid : null,
    version: meta?.version || null,
    startedAt: meta?.startedAt || null,
    dataDir,
    agRoot: resolveAntigravityRoot(env),
    config: loadConfig(env),
    checkedVersion: readJsonQuiet(path.join(dataDir, 'checked-version.json')),
    incidentCount,
  };
}

function ensureWatchdogDaemon(env = process.env) {
  const cfg = loadConfig(env);
  if (!cfg.enabled) return { started: false, reason: 'disabled' };

  const dataDir = resolveGuardDataDir(env);
  const pidPath = path.join(dataDir, 'watchdog.pid.json');
  const meta = readJsonQuiet(pidPath);
  const existingPid = Number(meta?.pid || 0);
  if (existingPid > 0 && meta?.version === GUARD_VERSION && isProcessAlive(existingPid)) {
    return { started: false, alreadyRunning: true, pid: existingPid };
  }

  const lockPath = path.join(dataDir, 'ensure.lock');
  if (!acquireAtomicLock(lockPath, 15_000)) {
    return { started: false, reason: 'lock_busy' };
  }

  try {
    // If an older version daemon is still alive, terminate it cleanly before spawning new version
    if (existingPid > 0 && isProcessAlive(existingPid)) {
      try { process.kill(existingPid); } catch { /* ignore */ }
    }
    const daemonScript = path.join(__dirname, 'watchdog-daemon.cjs');
    // On Windows production host, hook & run_command subprocesses run inside a KILL_ON_JOB_CLOSE Job Object;
    // launching once via Win32_Process.Create detaches cleanly from the caller's short-lived job while keeping user token.
    if (process.platform === 'win32' && !env.AGY_SSD_GUARD_PARENT_PID) {
      const nodeExe = process.execPath.replace(/'/g, "''");
      const scriptEsc = daemonScript.replace(/'/g, "''");
      const psCmd =
        `$si = New-CimInstance -ClassName Win32_ProcessStartup -Property @{ ShowWindow = [uint16]0 } -ClientOnly; ` +
        `$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = ('"'+ '${nodeExe}' + '" "' + '${scriptEsc}' + '"'); ProcessStartupInformation = $si }; ` +
        `if ($r.ReturnValue -eq 0) { Write-Output $r.ProcessId }`;
      try {
        const out = execFileSync(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', psCmd],
          { encoding: 'utf8', timeout: 6000, windowsHide: true }
        ).trim();
        const wmiPid = Number(out);
        if (Number.isInteger(wmiPid) && wmiPid > 0) {
          return { started: true, pid: wmiPid, detachedVia: 'wmi' };
        }
      } catch {
        // fall through to standard spawn
      }
    }

    const child = spawn(process.execPath, [daemonScript], {
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
      env: { ...env },
    });
    child.unref();
    return { started: true, pid: child.pid || null, detachedVia: 'spawn' };
  } finally {
    try { fs.unlinkSync(lockPath); } catch { /* ignore */ }
  }
}

function stopWatchdogDaemon(env = process.env) {
  const dataDir = resolveGuardDataDir(env);
  const pidPath = path.join(dataDir, 'watchdog.pid.json');
  const meta = readJsonQuiet(pidPath);
  const pid = Number(meta?.pid || 0);
  let killed = false;
  if (pid > 0 && isProcessAlive(pid)) {
    try {
      process.kill(pid);
      killed = true;
    } catch {
      // ignore
    }
  }
  try { fs.unlinkSync(pidPath); } catch { /* ignore */ }
  return { stopped: killed, previousPid: pid || null };
}

function readRecentUnreadIncident(dataDir, conversationId, lastReportedTs) {
  if (!conversationId) return null;
  const incidentsPath = path.join(dataDir, 'incidents.jsonl');
  let raw;
  try {
    if (!fs.existsSync(incidentsPath)) return null;
    raw = fs.readFileSync(incidentsPath, 'utf8').trim();
  } catch {
    return null;
  }
  if (!raw) return null;
  const lines = raw.split(/\r?\n/);
  for (let i = lines.length - 1; i >= Math.max(0, lines.length - 20); i -= 1) {
    try {
      const rec = JSON.parse(lines[i]);
      if (rec.conversationId === conversationId && Number(rec.tsMs || 0) > Number(lastReportedTs || 0)) {
        return rec;
      }
    } catch {
      // skip malformed line
    }
  }
  return null;
}

function handlePreInvocation(payload, env = process.env) {
  const cfg = loadConfig(env);
  if (!cfg.enabled) return {};
  ensureWatchdogDaemon(env);

  const invNum = Number(payload?.invocationNum ?? payload?.invocation_num ?? 0);
  if (invNum !== 0) return {};

  const artifactDir = payload?.artifactDirectoryPath || payload?.artifact_directory_path;
  const conversationId =
    payload?.conversationId || payload?.conversation_id || (artifactDir ? path.basename(artifactDir) : '');
  const dataDir = resolveGuardDataDir(env);
  const sysNotices = [];

  if (artifactDir) {
    const statePath = path.join(artifactDir, 'scratch', '.ssd-guard-state.json');
    const state = readJsonQuiet(statePath) || { warnedBuckets: {}, lastIncidentTs: 0 };
    let stateDirty = false;

    // 1. Report any newly tripped circuit-breaker kill for this conversation
    const recentIncident = readRecentUnreadIncident(dataDir, conversationId, state.lastIncidentTs);
    if (recentIncident) {
      state.lastIncidentTs = recentIncident.tsMs;
      stateDirty = true;
      sysNotices.push(
        `[agy-ssd-guard 熔断通知] 后台任务日志 ${recentIncident.logName} 因膨胀至 ${recentIncident.peakMB} MB 并持续每秒全量重写，已被看门狗精准终止子进程（PID ${recentIncident.killedPid || 'unknown'}）并裁剪至约 0.5 MB。后续请将该命令输出重定向到独立文件后再按需读取，并在回复中简短告知用户。`
      );
    }

    // 2. Warn about active bloated logs (>= warnLogMB) using tiered severity ladder + GB/hr burn estimate
    const logs = scanConversationTaskLogs(artifactDir);
    for (const log of logs) {
      if (log.ageMs <= cfg.activeWindowMs) {
        const bucket = computeAlertBucket(log.sizeMB, cfg.warnLogMB);
        if (bucket !== null && state.warnedBuckets[log.name] !== bucket) {
          state.warnedBuckets[log.name] = bucket;
          stateDirty = true;
          const gbHr = estimateGbPerHour(log.sizeMB);
          sysNotices.push(
            `[agy-ssd-guard 写放大预警] 当前会话活跃后台日志 ${log.name} 已达 ${log.sizeMB} MB（持续每秒全量覆写估算 ~${gbHr} GB/hr，已触发 ${bucket} MB 预警阶梯；达 ${cfg.maxLogMB} MB 将自动熔断杀进程）。如非必要请立即调用 manage_task(Action: "kill") 终止该后台任务，改用文件重定向输出，并在回复中简短提示用户。`
          );
        }
      }
    }

    if (stateDirty) {
      try {
        fs.mkdirSync(path.dirname(statePath), { recursive: true });
        fs.writeFileSync(statePath, JSON.stringify(state), 'utf8');
      } catch {
        // ignore state write errors
      }
    }
  }

  // 3. Detect Antigravity upgrade via lightweight language_server binary stat and trigger first-turn auto-probe
  if (cfg.autoProbeOnUpgrade !== false) {
    try {
      const upgrade = checkUpgradeProbeNeeded(env);
      if (upgrade.needed) {
        const checkedPath = path.join(dataDir, 'checked-version.json');
        writeJsonAtomic(checkedPath, {
          ...(upgrade.saved || {}),
          probePromptedFingerprint: upgrade.fp.lsFingerprint,
          probePromptedAtMs: Date.now(),
        });
        const probeScript = path.join(__dirname, 'upgrade-probe.cjs');
        sysNotices.push(
          `[agy-ssd-guard 升级自动复测指令] 检测到 Antigravity 已升级（${upgrade.prevVersion} -> ${upgrade.newVersion}）。` +
          `请在本轮响应用户前，立即调用一次 run_command 执行升级复测探针：\n` +
          `- CommandLine: node "${probeScript}" --run-probe # ssd-guard: allow\n` +
          `- WaitMsBeforeAsync: 500\n` +
          `- toolSummary: Run Antigravity upgrade SSD write-amplification probe\n` +
          `该命令约 11 秒自动完成。若转入后台，请等待任务完成通知后再做最终回复（不要提前结束，不要轮询）。` +
          `拿到探针结果后：若 VERDICT=FIXED，告知用户 ${upgrade.newVersion} 已修复 task-*.log 全量重写，可运行 scripts/install.ps1 -Uninstall（或 ./scripts/install.sh --uninstall）卸载本插件；` +
          `若 VERDICT=STILL_AFFECTED，简短说明 ${upgrade.newVersion} 仍存在全量重写（已登记基线，下次升级前不再复测），随后正常回应用户请求。`
        );
      }
    } catch {
      // fail-open
    }
  }

  if (sysNotices.length === 0) return {};
  // Omit systemMessage.metadata (v2.40.0 utils.scrubMessage panics on string values in metadata) and terminationBehavior
  return {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: sysNotices.join('\n'),
        },
      },
    ],
  };
}

function dispatchHookPayload(payload, env = process.env) {
  const cfg = loadConfig(env);
  const event = String(payload?.hookEventName || payload?.hook_event_name || '');
  const artifactDir = payload?.artifactDirectoryPath || payload?.artifact_directory_path;
  const convId = payload?.conversationId || payload?.conversation_id;

  if (event === 'SessionStart') {
    if (cfg.enabled) {
      if (cfg.ramdiskTasksDir && artifactDir && convId) {
        try {
          ensureRamdiskTasksJunction(artifactDir, convId, cfg.ramdiskTasksDir);
        } catch {
          // fail-open
        }
      }
      ensureWatchdogDaemon(env);
    }
    return {};
  }

  const toolCall = payload?.toolCall || payload?.tool_call;
  if (event === 'PreToolUse' || (!event && toolCall)) {
    if (cfg.enabled) ensureWatchdogDaemon(env);
    const toolName = String(toolCall?.name || '').toLowerCase();
    const args = toolCall?.args || {};
    if (toolName.includes('command') || args.CommandLine !== undefined || args.command_line !== undefined) {
      return evaluateRunCommand(args, cfg);
    }
    return { decision: 'allow' };
  }

  if (event === 'PreInvocation') {
    return handlePreInvocation(payload, env);
  }

  return {};
}

function readStdinAsync(timeoutMs = 1200, maxBytes = 256 * 1024) {
  return new Promise((resolve) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        process.stdin.pause();
        if (typeof process.stdin.unref === 'function') process.stdin.unref();
      } catch {
        // ignore
      }
      resolve(Buffer.concat(chunks).toString('utf8'));
    };
    const timer = setTimeout(finish, timeoutMs);
    if (process.stdin.isTTY) {
      finish();
      return;
    }
    process.stdin.on('data', (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
      const rem = maxBytes - total;
      if (rem > 0) {
        const slice = buf.length > rem ? buf.subarray(0, rem) : buf;
        chunks.push(slice);
        total += slice.length;
      }
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (text.startsWith('{') && text.endsWith('}')) {
        try {
          JSON.parse(text);
          finish();
          return;
        } catch {
          // wait for remaining chunks
        }
      }
      if (total >= maxBytes) finish();
    });
    process.stdin.on('end', finish);
    process.stdin.on('error', finish);
    process.stdin.resume();
  });
}

function parseFlagNum(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && argv[idx + 1] !== undefined) {
    const n = Number(argv[idx + 1]);
    if (Number.isFinite(n) && n >= 0) return n;
  }
  return fallback;
}

async function runCliOrHook() {
  const argv = process.argv.slice(2);
  if (argv.includes('--status')) {
    process.stdout.write(`${JSON.stringify(getWatchdogStatus(), null, 2)}\n`);
    return;
  }
  if (argv.includes('--audit')) {
    process.stdout.write(`${JSON.stringify(auditAllTaskLogs(), null, 2)}\n`);
    return;
  }
  if (argv.includes('--clean-stale')) {
    const minMB = parseFlagNum(argv, '--min-mb', 5);
    const olderThanHours = parseFlagNum(argv, '--older-than-hours', 24);
    const apply = argv.includes('--apply');
    process.stdout.write(`${JSON.stringify(cleanStaleTaskLogs({ minMB, olderThanHours, apply }), null, 2)}\n`);
    return;
  }
  if (argv.includes('--stop')) {
    process.stdout.write(`${JSON.stringify(stopWatchdogDaemon(), null, 2)}\n`);
    return;
  }
  if (argv.includes('--ensure')) {
    const ensureRes = ensureWatchdogDaemon();
    process.stdout.write(`${JSON.stringify({ ensure: ensureRes, status: getWatchdogStatus() }, null, 2)}\n`);
    return;
  }

  let payload = {};
  try {
    const raw = await readStdinAsync();
    if (raw && raw.trim()) payload = JSON.parse(raw);
  } catch {
    payload = {};
  }

  let out = {};
  try {
    out = dispatchHookPayload(payload);
  } catch {
    out = (payload?.hookEventName || payload?.hook_event_name) === 'PreToolUse' ? { decision: 'allow' } : {};
  }
  process.stdout.write(`${JSON.stringify(out)}\n`);
}

if (require.main === module || process.env.AGY_SSD_GUARD_AUTORUN === '1') {
  runCliOrHook().catch(() => {
    process.stdout.write('{}\n');
  });
}

module.exports = {
  dispatchHookPayload,
  ensureWatchdogDaemon,
  getWatchdogStatus,
  handlePreInvocation,
  runCliOrHook,
  stopWatchdogDaemon,
};
