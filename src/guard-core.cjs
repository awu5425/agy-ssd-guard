'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const GUARD_VERSION = '0.3.1';
const ALLOW_BYPASS_TOKEN = '# ssd-guard: allow';
const UPGRADE_PROMPT_COOLDOWN_MS = 10 * 60 * 1000;
const ALERT_LADDER_MB = Object.freeze([2, 5, 10, 20, 32, 50, 100, 250, 500, 1024]);

const DEFAULT_CONFIG = Object.freeze({
  enabled: true,
  autoProbeOnUpgrade: true,
  warnLogMB: 10,
  maxLogMB: 32,
  hardCapMB: 96,
  pollIntervalMs: 3000,
  activeWindowMs: 20000,
  keepHeadKB: 256,
  keepTailKB: 256,
  ramdiskTasksDir: '',
});

function resolveAntigravityRoot(env = process.env) {
  if (env.AGY_SSD_GUARD_AG_ROOT) return path.resolve(env.AGY_SSD_GUARD_AG_ROOT);
  return path.join(os.homedir(), '.gemini', 'antigravity');
}

function resolveGuardDataDir(env = process.env) {
  if (env.AGY_SSD_GUARD_DATA_DIR) return path.resolve(env.AGY_SSD_GUARD_DATA_DIR);
  return path.join(resolveAntigravityRoot(env), 'agy-ssd-guard');
}

function readJsonQuiet(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function loadConfig(env = process.env) {
  const dataDir = resolveGuardDataDir(env);
  const fileCfg = readJsonQuiet(path.join(dataDir, 'config.json')) || {};
  const num = (envVal, cfgVal, fallback) => {
    const parsedEnv = envVal !== undefined && envVal !== '' ? Number(envVal) : NaN;
    if (Number.isFinite(parsedEnv) && parsedEnv > 0) return parsedEnv;
    const parsedCfg = Number(cfgVal);
    if (Number.isFinite(parsedCfg) && parsedCfg > 0) return parsedCfg;
    return fallback;
  };
  return {
    enabled: env.AGY_SSD_GUARD_DISABLED === '1' ? false : (fileCfg.enabled !== false),
    autoProbeOnUpgrade:
      env.AGY_SSD_GUARD_AUTO_PROBE === '0'
        ? false
        : env.AGY_SSD_GUARD_AUTO_PROBE === '1'
          ? true
          : (fileCfg.autoProbeOnUpgrade !== false),
    warnLogMB: num(env.AGY_SSD_GUARD_WARN_MB, fileCfg.warnLogMB, DEFAULT_CONFIG.warnLogMB),
    maxLogMB: num(env.AGY_SSD_GUARD_MAX_MB, fileCfg.maxLogMB, DEFAULT_CONFIG.maxLogMB),
    hardCapMB: num(env.AGY_SSD_GUARD_HARD_MB, fileCfg.hardCapMB, DEFAULT_CONFIG.hardCapMB),
    pollIntervalMs: num(env.AGY_SSD_GUARD_POLL_MS, fileCfg.pollIntervalMs, DEFAULT_CONFIG.pollIntervalMs),
    activeWindowMs: num(env.AGY_SSD_GUARD_ACTIVE_MS, fileCfg.activeWindowMs, DEFAULT_CONFIG.activeWindowMs),
    keepHeadKB: num(env.AGY_SSD_GUARD_HEAD_KB, fileCfg.keepHeadKB, DEFAULT_CONFIG.keepHeadKB),
    keepTailKB: num(env.AGY_SSD_GUARD_TAIL_KB, fileCfg.keepTailKB, DEFAULT_CONFIG.keepTailKB),
    ramdiskTasksDir: String(env.AGY_SSD_GUARD_RAMDISK_DIR ?? fileCfg.ramdiskTasksDir ?? '').trim(),
  };
}

function stripQuotedLiterals(str) {
  return str.replace(/"(?:\\.|[^"\\])*"|'(?:''|[^'])*'/g, '"Q"');
}

function hasOutputRedirection(cmd) {
  if (typeof cmd !== 'string' || !cmd) return false;
  // Remove stream-merge tokens like 2>&1 or *>&1 which still leave stdout attached to the pipe
  const withoutMerge = cmd.replace(/(?:\*|[12])>&[12]/g, ' ');
  const unquoted = stripQuotedLiterals(withoutMerge);

  // 1. Top-level (unquoted) shell redirection: >, >>, 1>, 2>, *> to file, variable, or null sink
  if (/(?:^|[^-=<>])(?:\*|[12])?>>?\s*(?:\$null\b|\/dev\/null\b|nul\b|"Q"|\$[a-zA-Z_{]|[~.\w\\/])/i.test(unquoted)) {
    return true;
  }
  // 2. Quoted subshell redirection (e.g. sh -c "app > /tmp/app.log") must target an explicit path or null sink
  if (
    /(?:^|[^-=<>])(?:\*|[12])?>>?\s*(?:\$null\b|\/dev\/null\b|nul\b|["']?(?:[a-zA-Z]:[\\/]|\/|\.\.?[\\/]|\$env:|\$HOME[\\/]|~[\\/])[^\s"']+)/i.test(
      withoutMerge
    )
  ) {
    return true;
  }
  if (/\b(?:Out-File|Out-Null|Tee-Object|Set-Content|Add-Content)\b/i.test(unquoted)) {
    return true;
  }
  if (/\bStart-Process\b/i.test(unquoted) && /(?:-RedirectStandardOutput|-WindowStyle\s+Hidden)/i.test(withoutMerge)) {
    return true;
  }
  return false;
}

function detectUnboundedStreamReason(cmd) {
  if (/\badb(?:\.exe)?\b[^\n;|]*\blogcat\b/i.test(cmd) && !/\blogcat\b[^\n;|]*\s-(?:d|t|T)\b/.test(cmd)) {
    return '裸 `adb logcat` 会持续流式输出并触发 task-*.log 每秒全量重写；请加上 `-d -t 200` 单次采样或重定向到独立日志文件。';
  }
  if (/\b(?:docker|kubectl|podman)(?:\.exe)?\s+logs\b[^\n;|]*(?:\s-f\b|\s--follow\b)/i.test(cmd)) {
    return '`logs -f/--follow` 会持续刷屏触发 SSD 写放大；请去掉 `-f` 改为 `--tail 200` 单次读取，或将输出重定向到文件。';
  }
  if (/\btail(?:\.exe)?\s+(?:-[^\s]*[fF]\b|--follow\b)/i.test(cmd)) {
    return '`tail -f` 会持续阻塞并反复全量刷写 task-*.log；请改为单次读取尾部（如 `Get-Content -Tail 100`）。';
  }
  if (/\b(?:Get-Content|gc|cat)\b[^\n;|]*\s-Wait\b/i.test(cmd)) {
    return '`Get-Content -Wait` 会持续挂起并触发日志全量重写；请去掉 `-Wait` 仅做按需尾部读取。';
  }
  return null;
}

function isGuardSelfCommand(cmd) {
  if (typeof cmd !== 'string' || !cmd) return false;
  return /\bnode(?:\.exe)?\b[^\n;|&]*\b(?:upgrade-probe|hook-entry)\.cjs\b/i.test(cmd);
}

function extractShortFlagChars(rest) {
  const chars = new Set();
  const re = /(?:^|\s)-([a-zA-Z]+)(?=\s|$)/g;
  let m;
  while ((m = re.exec(rest)) !== null) {
    for (const ch of m[1]) chars.add(ch);
  }
  return chars;
}

function hasByteOrColumnCap(unquoted, rawCmd = '') {
  if (
    /(?:\|\s*(?:head|tail)\s+(?:-[a-zA-Z]*c|--bytes(?:=|\s+))|\|\s*cut\s+(?:-[a-zA-Z]*[cb]|--(?:characters|bytes))|\|\s*fold\b|\|\s*dd\b[^\n;&|]*\bcount=|\|\s*(?:Measure-Object|Group-Object)\b|\|\s*Select-Object\b[^\n;&|]*\bPath\b(?![^\n;&|]*\bLine\b))/i.test(
      unquoted
    )
  ) {
    return true;
  }
  if (rawCmd && /\|\s*(?:ForEach-Object|foreach|%)\s*\{[^}]*(?:\.Substring\s*\(|\[0\.\.\d+\])/i.test(rawCmd)) {
    return true;
  }
  return false;
}

function detectUnboundedSearchReason(cmd) {
  if (typeof cmd !== 'string' || !cmd) return null;
  if (hasOutputRedirection(cmd)) return null;

  const unquoted = stripQuotedLiterals(cmd);
  if (hasByteOrColumnCap(unquoted, cmd)) return null;

  const hasLineOnlyCap =
    /(?:\|\s*head\s+(?:-n\s*\d+|-\d+\b)|\|\s*(?:Select-Object|select)\s+[^\n;&|]*-(?:First|Last)\s+\d+)/i.test(
      unquoted
    );
  const lineCapNote = hasLineOnlyCap
    ? '（注意：`head -n` / `Select-Object -First` 只限行数，命中单行 245 MB 压缩 JSON 时仍会整行透传触发全量重写）'
    : '';

  const segments = unquoted
    .split(/(?:&&|\|\||[;&|\r\n]+)+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const hasPwshRecurse =
    /(?:(?:Get-ChildItem|gci|ls|dir)\b[^\n;&|]*-Recurse\b|-Path\s+[^\n;&|]*\*\*)/i.test(unquoted);

  for (const seg of segments) {
    let m = /^rg(?:\.exe)?\b(.*)$/i.exec(seg);
    if (m) {
      const rest = m[1];
      const short = extractShortFlagChars(rest);
      if (
        short.has('l') ||
        short.has('c') ||
        short.has('V') ||
        short.has('h') ||
        /--(?:files|files-with-matches|files-without-match|count|count-matches|version|help)\b/.test(rest)
      ) {
        continue;
      }
      const hasCol = /(?:--max-columns\b|(?:^|\s)-M\s*\d+)/.test(rest);
      const hasFsize = /--max-filesize\b/.test(rest);
      if (!hasCol || !hasFsize) {
        return `无界 \`rg\` 搜索可能命中压缩单行大文件导致日志暴涨${lineCapNote}；请加 \`--max-columns 300 --max-columns-preview --max-filesize 2M\`、使用 \`-l\`/\`-c\`，或重定向输出到文件。`;
      }
      continue;
    }

    m = /^(?:e|f)?grep(?:\.exe)?\b(.*)$/i.exec(seg);
    if (m) {
      const rest = m[1];
      const short = extractShortFlagChars(rest);
      const isRecursive = short.has('r') || short.has('R') || /--(?:recursive|dereference-recursive)\b/.test(rest);
      if (!isRecursive) continue;
      if (
        short.has('l') ||
        short.has('L') ||
        short.has('c') ||
        short.has('q') ||
        /--(?:files-with-matches|files-without-match|count|quiet|silent)\b/.test(rest)
      ) {
        continue;
      }
      return `无界递归 \`grep\` 可能命中单行超大文件导致日志暴涨${lineCapNote}；请加 \`-l\`/\`-c\`、管道 \`| head -c 65536\`、改用受限 \`rg\`，或重定向输出到文件。`;
    }

    m = /^git(?:\.exe)?(?:\s+(?:-\S+(?:\s+(?!grep\b)\S+)?))*\s+grep\b(.*)$/i.exec(seg);
    if (m) {
      const rest = m[1];
      const short = extractShortFlagChars(rest);
      if (
        short.has('l') ||
        short.has('c') ||
        short.has('q') ||
        /--(?:files-with-matches|name-only|count|quiet)\b/.test(rest)
      ) {
        continue;
      }
      return `无界 \`git grep\` 可能扫描到仓库内单行大文件并触发全量覆写${lineCapNote}；请加 \`-l\`/\`-c\`、\`| head -c 65536\` 或重定向到文件。`;
    }

    m = /^findstr(?:\.exe)?\b(.*)$/i.exec(seg);
    if (m) {
      const rest = m[1];
      const isRec = /(?:^|\s)\/[a-zA-Z]*s[a-zA-Z]*(?=\s|$)/i.test(rest);
      if (!isRec) continue;
      const namesOnly = /(?:^|\s)\/[a-zA-Z]*m[a-zA-Z]*(?=\s|$)/i.test(rest);
      if (namesOnly) continue;
      return `无界递归 \`findstr /s\` 可能命中单行大文件导致写放大${lineCapNote}；请加 \`/m\`、管道截断字节，或重定向输出到文件。`;
    }

    m = /^(?:Select-String|sls)\b(.*)$/i.exec(seg);
    if (m) {
      const rest = m[1];
      if (!hasPwshRecurse && !/\*\*/.test(rest)) continue;
      if (/-Quiet\b/i.test(rest)) continue;
      return `无界递归 \`Select-String\` 可能将单行大文件完整刷入任务日志${lineCapNote}；请用 \`-Quiet\`、\`ForEach-Object { $_.Line.Substring(0, 120) }\` 截断行宽，或重定向输出到文件。`;
    }
  }

  return null;
}

function evaluateRunCommand(args = {}, cfg = DEFAULT_CONFIG) {
  if (!cfg.enabled) return { decision: 'allow' };
  const cmd = String(args.CommandLine ?? args.command_line ?? args.command ?? '');
  if (!cmd.trim()) return { decision: 'allow' };
  if (cmd.includes(ALLOW_BYPASS_TOKEN)) return { decision: 'allow' };
  if (isGuardSelfCommand(cmd)) return { decision: 'allow' };

  const isDaemon = args.IsDaemon === true || args.is_daemon === true;
  const redirected = hasOutputRedirection(cmd);
  if (isDaemon && !redirected) {
    return {
      decision: 'deny',
      reason:
        '[agy-ssd-guard] 已拦截未重定向输出的常驻后台命令（IsDaemon=true）。Antigravity 会每秒把后台管道累计输出全量覆盖重写到 task-*.log，长期运行会造成平方级 SSD 磨损。请将 stdout/stderr 重定向到独立文件（例如 `*> "$env:TEMP\\daemon.log"` 或 `Start-Process -RedirectStandardOutput`）后再按需读取尾部；如确需直连管道可在命令末尾加 `# ssd-guard: allow`。',
    };
  }

  const rawWait = args.WaitMsBeforeAsync ?? args.wait_ms_before_async ?? args.waitMsBeforeAsync;
  if (rawWait !== undefined && rawWait !== null && rawWait !== '') {
    const waitMs = Number(rawWait);
    if (Number.isFinite(waitMs) && waitMs <= 1000 && !redirected) {
      return {
        decision: 'deny',
        reason:
          `[agy-ssd-guard] 已拦截未重定向输出的刻意后台命令（WaitMsBeforeAsync=${waitMs} <= 1000）。短超时立刻转后台会把全部 stdout/stderr 送入 task-*.log 触发每秒全量重写；请将输出重定向到文件（如 \`*> "$env:TEMP\\bg.log"\` / \`> bg.log 2>&1\`）或调高 WaitMsBeforeAsync，确需放行可在末尾加 \`${ALLOW_BYPASS_TOKEN}\`。`,
      };
    }
  }

  if (!redirected) {
    const streamIssue = detectUnboundedStreamReason(cmd);
    if (streamIssue) {
      return {
        decision: 'deny',
        reason: `[agy-ssd-guard] ${streamIssue}（确需放行可在末尾加 \`${ALLOW_BYPASS_TOKEN}\`）`,
      };
    }
    const searchIssue = detectUnboundedSearchReason(cmd);
    if (searchIssue) {
      return {
        decision: 'deny',
        reason: `[agy-ssd-guard] ${searchIssue}（确需放行可在末尾加 \`${ALLOW_BYPASS_TOKEN}\`）`,
      };
    }
  }

  return { decision: 'allow' };
}

function scanConversationTaskLogs(artifactDir, nowMs = Date.now()) {
  if (!artifactDir) return [];
  const tasksDir = path.join(artifactDir, '.system_generated', 'tasks');
  let entries;
  try {
    entries = fs.readdirSync(tasksDir);
  } catch {
    return [];
  }
  const results = [];
  for (const name of entries) {
    if (!/^task-\d+\.log$/i.test(name)) continue;
    const fullPath = path.join(tasksDir, name);
    try {
      const st = fs.statSync(fullPath);
      if (!st.isFile()) continue;
      results.push({
        name,
        path: fullPath,
        sizeBytes: st.size,
        sizeMB: Number((st.size / (1024 * 1024)).toFixed(3)),
        birthtimeMs: st.birthtimeMs || st.ctimeMs || st.mtimeMs,
        mtimeMs: st.mtimeMs,
        ageMs: Math.max(0, nowMs - st.mtimeMs),
      });
    } catch {
      // ignore transient races
    }
  }
  results.sort((a, b) => b.sizeBytes - a.sizeBytes);
  return results;
}

function compactOversizedLogFile(filePath, opts = {}) {
  const keepHeadBytes = Math.max(4096, Math.floor((opts.keepHeadKB ?? 256) * 1024));
  const keepTailBytes = Math.max(4096, Math.floor((opts.keepTailKB ?? 256) * 1024));
  const st = fs.statSync(filePath);
  const banner =
    `\n\n=== [AGY-SSD-GUARD CIRCUIT BREAKER @ ${new Date().toISOString()}] ===\n` +
    `Killed runaway background task (${opts.killedInfo || 'pipe closed'}) because ${path.basename(filePath)} ` +
    `reached ${(st.size / (1024 * 1024)).toFixed(2)} MB under 1-second full-buffer rewrite amplification.\n` +
    `Log compacted to head ${Math.round(keepHeadBytes / 1024)} KB + tail ${Math.round(keepTailBytes / 1024)} KB to protect SSD lifespan.\n` +
    `=====================================================================\n\n`;

  if (st.size <= keepHeadBytes + keepTailBytes + Buffer.byteLength(banner, 'utf8') + 4096) {
    return { compacted: false, originalBytes: st.size, finalBytes: st.size };
  }

  const fd = fs.openSync(filePath, 'r');
  let headBuf;
  let tailBuf;
  try {
    headBuf = Buffer.allocUnsafe(keepHeadBytes);
    const headRead = fs.readSync(fd, headBuf, 0, keepHeadBytes, 0);
    headBuf = headBuf.subarray(0, headRead);

    tailBuf = Buffer.allocUnsafe(keepTailBytes);
    const tailOffset = Math.max(keepHeadBytes, st.size - keepTailBytes);
    const tailRead = fs.readSync(fd, tailBuf, 0, keepTailBytes, tailOffset);
    tailBuf = tailBuf.subarray(0, tailRead);
  } finally {
    fs.closeSync(fd);
  }

  const outBuf = Buffer.concat([headBuf, Buffer.from(banner, 'utf8'), tailBuf]);
  const tmpPath = `${filePath}.ssdguard.tmp`;
  fs.writeFileSync(tmpPath, outBuf);
  try {
    // shortcut: backup-swap not needed when target isn't held open, fall back to direct write if Windows rename collides
    fs.renameSync(tmpPath, filePath);
  } catch {
    fs.writeFileSync(filePath, outBuf);
    try { fs.unlinkSync(tmpPath); } catch { /* ignore */ }
  }
  return { compacted: true, originalBytes: st.size, finalBytes: outBuf.length };
}

function ensureRamdiskTasksJunction(artifactDir, conversationId, ramdiskRoot) {
  if (!artifactDir || !conversationId || !ramdiskRoot) return { linked: false, reason: 'unconfigured' };
  const safeId = String(conversationId).replace(/[^a-zA-Z0-9_-]/g, '');
  if (!safeId || safeId !== conversationId) return { linked: false, reason: 'invalid_conversation_id' };
  if (!fs.existsSync(ramdiskRoot)) return { linked: false, reason: 'ramdisk_root_missing' };

  const sysGenDir = path.join(artifactDir, '.system_generated');
  const tasksPath = path.join(sysGenDir, 'tasks');
  const targetDir = path.join(ramdiskRoot, safeId);

  try {
    const lst = fs.lstatSync(tasksPath);
    if (lst.isSymbolicLink()) return { linked: true, alreadyLinked: true, targetDir };
    // Existing directory: only replace if empty (never destroy active logs mid-session)
    const existing = fs.readdirSync(tasksPath);
    if (existing.length > 0) return { linked: false, reason: 'tasks_dir_non_empty' };
    fs.rmdirSync(tasksPath);
  } catch (err) {
    if (err && err.code !== 'ENOENT') return { linked: false, reason: err.code || 'stat_error' };
  }

  fs.mkdirSync(sysGenDir, { recursive: true });
  fs.mkdirSync(targetDir, { recursive: true });
  fs.symlinkSync(targetDir, tasksPath, process.platform === 'win32' ? 'junction' : 'dir');
  return { linked: true, alreadyLinked: false, targetDir };
}

function isProtectedChildCommand(name = '', cmdLine = '') {
  const lowerName = String(name).toLowerCase();
  const lowerCmd = String(cmdLine).toLowerCase();
  if (!lowerName) return true;
  if (lowerName.includes('language_server') || lowerName === 'conhost.exe' || lowerName.includes('cua-driver')) {
    return true;
  }
  if (
    lowerCmd.includes('mcp-server') ||
    lowerCmd.includes('mcp_server') ||
    lowerCmd.includes('sidecar_sdk') ||
    lowerCmd.includes('watchdog-daemon.cjs') ||
    lowerCmd.includes('hook-entry.cjs') ||
    lowerCmd.includes('multicall schedule')
  ) {
    return true;
  }
  return false;
}

function selectRunawayChildProcess(candidates, logBirthMs, commandHint = '') {
  if (!Array.isArray(candidates) || candidates.length === 0) return null;
  const shellNames = new Set(['powershell.exe', 'pwsh.exe', 'cmd.exe', 'bash', 'sh', 'zsh']);
  const eligible = candidates.filter((proc) => {
    if (!proc || !Number.isInteger(proc.pid) || proc.pid <= 0) return false;
    if (isProtectedChildCommand(proc.name, proc.commandLine)) return false;
    const lowerName = String(proc.name || '').toLowerCase();
    return shellNames.has(lowerName);
  });
  if (eligible.length === 0) return null;

  const trimmedHint = String(commandHint || '').trim();
  if (trimmedHint.length >= 8) {
    const byHint = eligible.find((p) => String(p.commandLine || '').includes(trimmedHint));
    if (byHint) return byHint;
  }

  if (Number.isFinite(logBirthMs) && logBirthMs > 0) {
    const scored = eligible
      .map((p) => {
        const createdMs = Number(p.creationMs || 0);
        const delta = createdMs > 0 ? Math.abs(createdMs - logBirthMs) : Number.MAX_SAFE_INTEGER;
        return { proc: p, delta };
      })
      .sort((a, b) => a.delta - b.delta);
    // Must have started reasonably near or before log file creation (avoid killing a brand-new command started minutes later)
    if (scored[0].delta <= 120_000 || eligible.length === 1) {
      return scored[0].proc;
    }
  }

  return eligible.length === 1 ? eligible[0] : null;
}

function acquireAtomicLock(lockPath, ttlMs = 30_000) {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  const payload = JSON.stringify({ pid: process.pid, ts: Date.now() });
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const fd = fs.openSync(lockPath, 'wx', 0o600);
      try {
        fs.writeSync(fd, payload, 0, 'utf8');
      } finally {
        fs.closeSync(fd);
      }
      return true;
    } catch (err) {
      if (err?.code !== 'EEXIST') return false;
      try {
        const st = fs.statSync(lockPath);
        if (Date.now() - st.mtimeMs < ttlMs) return false;
        fs.unlinkSync(lockPath);
      } catch {
        return false;
      }
    }
  }
  return false;
}

function isProcessAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

function writeJsonAtomic(filePath, value) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const json = JSON.stringify(value, null, 2);
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, json, 'utf8');
  try {
    fs.renameSync(tmpPath, filePath);
  } catch {
    fs.writeFileSync(filePath, json, 'utf8');
    try { fs.unlinkSync(tmpPath); } catch { /* ignore */ }
  }
}

function getLanguageServerRelativePath() {
  return process.platform === 'win32'
    ? path.join('resources', 'bin', 'language_server.exe')
    : path.join('resources', 'bin', 'language_server');
}

function resolveAntigravityInstallDir(env = process.env) {
  if (env.AGY_SSD_GUARD_INSTALL_DIR) return path.resolve(env.AGY_SSD_GUARD_INSTALL_DIR);
  if (env.AGY_SSD_GUARD_LS_EXE) return path.resolve(path.dirname(env.AGY_SSD_GUARD_LS_EXE), '..', '..');
  // Keep isolated test environments decoupled from host Antigravity binaries unless explicitly overridden
  if (env.AGY_SSD_GUARD_AG_ROOT || env.AGY_SSD_GUARD_DATA_DIR) return null;

  const home = os.homedir();
  const candidates = [];
  if (process.platform === 'win32') {
    const la = env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    candidates.push(
      path.join(la, 'Programs', 'antigravity'),
      path.join(la, 'Programs', 'Antigravity'),
      path.join(la, 'Antigravity'),
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Antigravity.app/Contents/Resources',
      path.join(home, 'Applications', 'Antigravity.app', 'Contents', 'Resources'),
    );
  } else {
    candidates.push(
      '/opt/Antigravity',
      '/opt/antigravity',
      '/usr/share/antigravity',
      path.join(home, '.local', 'share', 'antigravity'),
    );
  }

  const relLs = getLanguageServerRelativePath();
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, relLs))) return dir;
  }
  return null;
}

function getLanguageServerFingerprint(env = process.env) {
  let lsPath = env.AGY_SSD_GUARD_LS_EXE ? path.resolve(env.AGY_SSD_GUARD_LS_EXE) : '';
  let installDir = env.AGY_SSD_GUARD_INSTALL_DIR ? path.resolve(env.AGY_SSD_GUARD_INSTALL_DIR) : '';
  if (!lsPath) {
    installDir = resolveAntigravityInstallDir(env) || '';
    if (!installDir) return null;
    lsPath = path.join(installDir, getLanguageServerRelativePath());
  } else if (!installDir) {
    installDir = path.resolve(path.dirname(lsPath), '..', '..');
  }
  try {
    const st = fs.statSync(lsPath);
    if (!st.isFile()) return null;
    return {
      lsPath,
      installDir,
      lsFingerprint: `${st.size}:${Math.floor(st.mtimeMs)}`,
    };
  } catch {
    return null;
  }
}

function readAntigravityAppVersion(installDir, env = process.env) {
  if (env.AGY_SSD_GUARD_APP_VERSION) return String(env.AGY_SSD_GUARD_APP_VERSION).trim();
  if (!installDir) return 'unknown';

  if (process.platform === 'win32') {
    const exePath = path.join(installDir, 'Antigravity.exe');
    if (fs.existsSync(exePath)) {
      try {
        const escaped = exePath.replace(/'/g, "''");
        const cmd =
          `$v = (Get-Item -LiteralPath '${escaped}').VersionInfo; ` +
          `if ($v.FileVersion) { $v.FileVersion } elseif ($v.ProductVersion) { $v.ProductVersion }`;
        const ver = execFileSync(
          'powershell.exe',
          ['-NoProfile', '-NonInteractive', '-Command', cmd],
          { encoding: 'utf8', timeout: 5000, windowsHide: true }
        ).trim();
        if (ver) return ver;
      } catch {
        // fall through
      }
    }
  } else {
    const pkgPath = path.join(installDir, 'app', 'package.json');
    const pkg = readJsonQuiet(pkgPath);
    if (typeof pkg?.version === 'string' && pkg.version.trim()) return pkg.version.trim();
  }
  return 'unknown';
}

function classifyProbeResult({ payloadMB, ticksDeltaMB, totalDeltaMB, tickDeltasMB }) {
  const safePayload = Math.max(0.1, Number(payloadMB) || 2.0);
  const ticks = Number(ticksDeltaMB) || 0;
  const total = Number(totalDeltaMB) || 0;
  const amplificationRatio = Number((total / safePayload).toFixed(2));

  if (Array.isArray(tickDeltasMB) && tickDeltasMB.length >= 3) {
    const sorted = tickDeltasMB.map(Number).filter(Number.isFinite).sort((a, b) => a - b);
    if (sorted.length >= 3) {
      const medianTickMB = Number(sorted[Math.floor(sorted.length / 2)].toFixed(3));
      const fullRewriteTicks = sorted.filter((d) => d >= safePayload * 0.75).length;
      if (fullRewriteTicks >= 3 || medianTickMB >= safePayload * 0.75) {
        return { verdict: 'still_affected', amplificationRatio, medianTickMB, fullRewriteTicks };
      }
      if (fullRewriteTicks === 0 && medianTickMB <= Math.min(0.6, safePayload * 0.25)) {
        return { verdict: 'fixed', amplificationRatio, medianTickMB, fullRewriteTicks };
      }
      if (ticks <= safePayload && amplificationRatio < 2.2) {
        return { verdict: 'fixed', amplificationRatio, medianTickMB, fullRewriteTicks };
      }
      if (ticks >= safePayload * 2.5 || amplificationRatio >= 3.5) {
        return { verdict: 'still_affected', amplificationRatio, medianTickMB, fullRewriteTicks };
      }
      return { verdict: 'inconclusive', amplificationRatio, medianTickMB, fullRewriteTicks };
    }
  }

  if (ticks <= safePayload && amplificationRatio < 2.2) {
    return { verdict: 'fixed', amplificationRatio };
  }
  if (ticks >= safePayload * 2.5 || amplificationRatio >= 3.5) {
    return { verdict: 'still_affected', amplificationRatio };
  }
  return { verdict: 'inconclusive', amplificationRatio };
}

function checkUpgradeProbeNeeded(env = process.env, nowMs = Date.now()) {
  const fp = getLanguageServerFingerprint(env);
  const dataDir = resolveGuardDataDir(env);
  const saved = readJsonQuiet(path.join(dataDir, 'checked-version.json'));
  if (!fp) return { needed: false, reason: 'ls_not_found', fp: null, saved };
  if (saved?.lsFingerprint === fp.lsFingerprint) {
    return { needed: false, reason: 'up_to_date', fp, saved };
  }
  if (
    saved?.probePromptedFingerprint === fp.lsFingerprint &&
    nowMs - Number(saved.probePromptedAtMs || 0) < UPGRADE_PROMPT_COOLDOWN_MS
  ) {
    return { needed: false, reason: 'cooldown', fp, saved };
  }
  const newVersion = readAntigravityAppVersion(fp.installDir, env);
  return {
    needed: true,
    prevVersion: saved?.appVersion || 'unknown',
    newVersion,
    fp,
    saved,
  };
}

function computeAlertBucket(sizeMB, warnLogMB = DEFAULT_CONFIG.warnLogMB) {
  const safeWarn = Math.max(0.1, Number(warnLogMB) || DEFAULT_CONFIG.warnLogMB);
  const size = Number(sizeMB) || 0;
  if (size < safeWarn) return null;
  const tiers = [safeWarn, ...ALERT_LADDER_MB.filter((t) => t > safeWarn)];
  let chosen = safeWarn;
  for (const tier of tiers) {
    if (size >= tier) chosen = tier;
  }
  return chosen;
}

function estimateGbPerHour(sizeMB) {
  return Number((((Number(sizeMB) || 0) * 3600) / 1024).toFixed(1));
}

function listAllBrainTaskLogs(env = process.env, nowMs = Date.now()) {
  const agRoot = resolveAntigravityRoot(env);
  const cfg = loadConfig(env);
  const brainDir = path.join(agRoot, 'brain');
  let convEntries = [];
  try {
    convEntries = fs.readdirSync(brainDir, { withFileTypes: true });
  } catch {
    return { agRoot, cfg, logs: [] };
  }

  const logs = [];
  for (const conv of convEntries) {
    if (!conv.isDirectory()) continue;
    const convDir = path.join(brainDir, conv.name);
    const tasksDir = path.join(convDir, '.system_generated', 'tasks');
    let fileNames;
    try {
      fileNames = fs.readdirSync(tasksDir);
    } catch {
      continue;
    }
    for (const name of fileNames) {
      if (!/^task-\d+\.log$/i.test(name)) continue;
      const fullPath = path.join(tasksDir, name);
      try {
        const st = fs.lstatSync(fullPath);
        if (!st.isFile()) continue;
        const ageMs = Math.max(0, nowMs - st.mtimeMs);
        const sizeMB = Number((st.size / (1024 * 1024)).toFixed(3));
        logs.push({
          conversationId: conv.name,
          name,
          path: fullPath,
          sizeBytes: st.size,
          sizeMB,
          ageMs,
          ageSec: Math.round(ageMs / 1000),
          active: ageMs <= cfg.activeWindowMs,
          estGbPerHr: estimateGbPerHour(sizeMB),
        });
      } catch {
        // ignore transient races
      }
    }
  }
  logs.sort((a, b) => b.sizeBytes - a.sizeBytes);
  return { agRoot, cfg, logs };
}

function auditAllTaskLogs(env = process.env, nowMs = Date.now()) {
  const { agRoot, logs } = listAllBrainTaskLogs(env, nowMs);
  let totalBytes = 0;
  let ge1MB = 0;
  let ge5MB = 0;
  let ge20MB = 0;
  let activeCount = 0;

  for (const l of logs) {
    totalBytes += l.sizeBytes;
    if (l.sizeBytes >= 1024 * 1024) ge1MB += 1;
    if (l.sizeBytes >= 5 * 1024 * 1024) ge5MB += 1;
    if (l.sizeBytes >= 20 * 1024 * 1024) ge20MB += 1;
    if (l.active) activeCount += 1;
  }

  return {
    agRoot,
    totalFiles: logs.length,
    totalSizeMB: Number((totalBytes / (1024 * 1024)).toFixed(2)),
    buckets: { ge1MB, ge5MB, ge20MB },
    activeCount,
    topLogs: logs.slice(0, 10).map((l) => ({
      conversationId: l.conversationId,
      name: l.name,
      path: l.path,
      sizeBytes: l.sizeBytes,
      sizeMB: l.sizeMB,
      ageSec: l.ageSec,
      active: l.active,
      estGbPerHr: l.estGbPerHr,
    })),
  };
}

function cleanStaleTaskLogs(opts = {}, env = process.env, nowMs = Date.now()) {
  const minMB = Number.isFinite(Number(opts.minMB)) ? Math.max(0, Number(opts.minMB)) : 5;
  const olderThanHours = Number.isFinite(Number(opts.olderThanHours))
    ? Math.max(0, Number(opts.olderThanHours))
    : 24;
  const apply = opts.apply === true;
  const minBytes = minMB * 1024 * 1024;
  const minAgeMs = olderThanHours * 3600 * 1000;

  const { agRoot, cfg, logs } = listAllBrainTaskLogs(env, nowMs);
  const matched = [];
  let matchedBytes = 0;
  let deletedCount = 0;
  let freedBytes = 0;

  for (const log of logs) {
    if (log.sizeBytes < minBytes) continue;
    if (log.ageMs <= cfg.activeWindowMs || log.ageMs < minAgeMs) continue;
    // Re-verify allowlist parent-directory & filename contract before touching filesystem
    const base = path.basename(log.path);
    const parentTasks = path.dirname(log.path);
    const parentSysGen = path.dirname(parentTasks);
    if (
      !/^task-\d+\.log$/i.test(base) ||
      path.basename(parentTasks) !== 'tasks' ||
      path.basename(parentSysGen) !== '.system_generated'
    ) {
      continue;
    }

    let deleted = false;
    if (apply) {
      try {
        const st = fs.lstatSync(log.path);
        if (st.isFile()) {
          fs.unlinkSync(log.path);
          deleted = true;
          deletedCount += 1;
          freedBytes += log.sizeBytes;
        }
      } catch {
        // leave deleted = false on error
      }
    }
    matchedBytes += log.sizeBytes;
    matched.push({
      conversationId: log.conversationId,
      name: log.name,
      path: log.path,
      sizeMB: log.sizeMB,
      ageHours: Number((log.ageMs / (3600 * 1000)).toFixed(1)),
      deleted,
    });
  }

  return {
    dryRun: !apply,
    agRoot,
    minMB,
    olderThanHours,
    matchedCount: matched.length,
    matchedMB: Number((matchedBytes / (1024 * 1024)).toFixed(2)),
    deletedCount,
    freedMB: Number((freedBytes / (1024 * 1024)).toFixed(2)),
    files: matched,
  };
}

function parsePosixPsOutput(output) {
  if (typeof output !== 'string' || !output.trim()) return [];
  const rows = [];
  for (const rawLine of output.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const m = line.match(/^(\d+)\s+(\d+)\s+(.+)$/);
    if (!m) continue;
    const pid = Number(m[1]);
    const ppid = Number(m[2]);
    const commandLine = m[3].trim();
    if (!Number.isInteger(pid) || pid <= 0 || !Number.isInteger(ppid) || ppid < 0) continue;
    const firstTok = (commandLine.split(/\s+/)[0] || '').replace(/^-+/, '');
    let name = path.posix.basename(firstTok);
    if (commandLine.includes('language_server')) {
      name = 'language_server';
    }
    rows.push({
      pid,
      ppid,
      name,
      creationMs: 0,
      commandLine,
    });
  }
  return rows;
}

module.exports = {
  ALERT_LADDER_MB,
  ALLOW_BYPASS_TOKEN,
  DEFAULT_CONFIG,
  GUARD_VERSION,
  UPGRADE_PROMPT_COOLDOWN_MS,
  acquireAtomicLock,
  auditAllTaskLogs,
  checkUpgradeProbeNeeded,
  classifyProbeResult,
  cleanStaleTaskLogs,
  compactOversizedLogFile,
  computeAlertBucket,
  detectUnboundedSearchReason,
  detectUnboundedStreamReason,
  ensureRamdiskTasksJunction,
  estimateGbPerHour,
  evaluateRunCommand,
  getLanguageServerFingerprint,
  hasByteOrColumnCap,
  hasOutputRedirection,
  isGuardSelfCommand,
  isProcessAlive,
  isProtectedChildCommand,
  loadConfig,
  parsePosixPsOutput,
  readAntigravityAppVersion,
  readJsonQuiet,
  resolveAntigravityInstallDir,
  resolveAntigravityRoot,
  resolveGuardDataDir,
  scanConversationTaskLogs,
  selectRunawayChildProcess,
  writeJsonAtomic,
};
