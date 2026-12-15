'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const {
  GUARD_VERSION,
  auditAllTaskLogs,
  classifyProbeResult,
  cleanStaleTaskLogs,
  compactOversizedLogFile,
  computeAlertBucket,
  ensureRamdiskTasksJunction,
  estimateGbPerHour,
  evaluateRunCommand,
  getLanguageServerFingerprint,
  hasOutputRedirection,
  isProcessAlive,
  parsePosixPsOutput,
  selectRunawayChildProcess,
} = require('../src/guard-core.cjs');
const { dispatchHookPayload } = require('../src/hook-entry.cjs');

test('Layer 1 PreToolUse blocks unredirected daemons & unbounded streams, allows safe or redirected commands', () => {
  // Unredirected daemon -> MUST DENY
  const blockedDaemon = evaluateRunCommand({ CommandLine: 'npm run dev', IsDaemon: true });
  assert.equal(blockedDaemon.decision, 'deny');
  assert.match(blockedDaemon.reason, /IsDaemon=true/);

  // Arrow functions, quoted comparisons, or bare 2>&1 merges must NOT be misclassified as file redirection
  assert.equal(hasOutputRedirection('node -e "const f = (x) => x > 0"'), false);
  assert.equal(hasOutputRedirection('npm run dev 2>&1'), false);
  assert.equal(hasOutputRedirection('sh -c "npm run dev > /tmp/dev.log 2>&1"'), true);
  const fakeRedirectDaemon = evaluateRunCommand({
    CommandLine: 'node -e "setInterval(() => console.log(1), 500)"',
    IsDaemon: true,
  });
  assert.equal(fakeRedirectDaemon.decision, 'deny');

  // Properly redirected daemon -> ALLOW
  const allowedDaemon = evaluateRunCommand({
    CommandLine: 'npm run dev *> "$env:TEMP\\vite-dev.log"',
    IsDaemon: true,
  });
  assert.equal(allowedDaemon.decision, 'allow');

  // Unbounded streams -> DENY unless bounded or redirected
  assert.equal(evaluateRunCommand({ CommandLine: 'adb logcat', IsDaemon: false }).decision, 'deny');
  assert.equal(evaluateRunCommand({ CommandLine: 'adb logcat -d -t 200', IsDaemon: false }).decision, 'allow');
  assert.equal(evaluateRunCommand({ CommandLine: 'docker logs -f web', IsDaemon: false }).decision, 'deny');
  assert.equal(evaluateRunCommand({ CommandLine: 'docker logs --tail 100 web', IsDaemon: false }).decision, 'allow');
  assert.equal(evaluateRunCommand({ CommandLine: 'Get-Content app.log -Wait', IsDaemon: false }).decision, 'deny');

  // Explicit escape hatch -> ALLOW
  assert.equal(
    evaluateRunCommand({ CommandLine: 'npm run dev # ssd-guard: allow', IsDaemon: true }).decision,
    'allow'
  );
});

test('Surgical process matcher never touches MCP servers or sidecars', () => {
  const now = Date.now();
  const children = [
    { pid: 101, name: 'node.exe', creationMs: now - 50000, commandLine: 'node C:/plugins/agy-fast/dist/mcp-server.mjs' },
    { pid: 102, name: 'python.exe', creationMs: now - 50000, commandLine: 'python.exe -m mcp_server' },
    { pid: 103, name: 'cua-driver.exe', creationMs: now - 50000, commandLine: 'cua-driver.exe mcp' },
    { pid: 104, name: 'cmd.exe', creationMs: now - 50000, commandLine: 'cmd.exe /c agy-node.cmd sidecar_sdk/register_loader.js' },
    { pid: 105, name: 'language_server.exe', creationMs: now - 50000, commandLine: 'language_server.exe multicall schedule' },
    { pid: 201, name: 'powershell.exe', creationMs: now - 12000, commandLine: 'powershell.exe -Command "cargo test --workspace"' },
    { pid: 202, name: 'powershell.exe', creationMs: now - 500, commandLine: 'powershell.exe -Command "Get-ChildItem -Recurse"' },
  ];

  // Matches by birth time or command hint, never protected children
  const pickedByBirth = selectRunawayChildProcess(children, now - 600, '');
  assert.equal(pickedByBirth.pid, 202);

  const pickedByHint = selectRunawayChildProcess(children, now - 600, 'cargo test --workspace');
  assert.equal(pickedByHint.pid, 201);

  // If ONLY protected MCP/sidecar children exist, returns null (0 collateral kills)
  const onlyProtected = children.slice(0, 5);
  assert.equal(selectRunawayChildProcess(onlyProtected, now, ''), null);
});

test('Layer 2 PreInvocation warns once per size bucket on active bloated logs & ignores invocationNum > 0', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-preinv-'));
  try {
    const agRoot = path.join(tmpRoot, 'ag');
    const dataDir = path.join(agRoot, 'agy-ssd-guard');
    const convDir = path.join(agRoot, 'brain', 'conv-test-1');
    const tasksDir = path.join(convDir, '.system_generated', 'tasks');
    fs.mkdirSync(tasksDir, { recursive: true });
    fs.writeFileSync(path.join(tasksDir, 'task-9.log'), Buffer.alloc(2 * 1024 * 1024, 0x41));

    const env = {
      ...process.env,
      AGY_SSD_GUARD_AG_ROOT: agRoot,
      AGY_SSD_GUARD_DATA_DIR: dataDir,
      AGY_SSD_GUARD_WARN_MB: '1.5',
      AGY_SSD_GUARD_MAX_MB: '10',
      // Disable spawning real background daemon during pure unit test
    };
    // Pre-seed pid file pointing to current test pid so ensureWatchdogDaemon is a no-op
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(
      path.join(dataDir, 'watchdog.pid.json'),
      JSON.stringify({ pid: process.pid, version: GUARD_VERSION })
    );

    // invocationNum = 1 -> must NOT inject
    const skipFollowup = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 1, conversationId: 'conv-test-1', artifactDirectoryPath: convDir },
      env
    );
    assert.deepEqual(skipFollowup, {});

    // invocationNum omitted (protojson 0) -> MUST inject warning
    const firstTurn = dispatchHookPayload(
      { hookEventName: 'PreInvocation', conversationId: 'conv-test-1', artifactDirectoryPath: convDir },
      env
    );
    assert.equal(Array.isArray(firstTurn.injectSteps), true);
    assert.equal(firstTurn.injectSteps.length, 1);
    assert.match(firstTurn.injectSteps[0].systemMessage.systemMessage, /task-9\.log/);

    // Second call at same size bucket -> deduplicated (empty {})
    const duplicateTurn = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, conversationId: 'conv-test-1', artifactDirectoryPath: convDir },
      env
    );
    assert.deepEqual(duplicateTurn, {});
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('RAMDisk junction helper links empty tasks directory without elevation', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-junction-'));
  try {
    const convDir = path.join(tmpRoot, 'brain', 'conv-ram-1');
    const ramRoot = path.join(tmpRoot, 'ramdisk');
    fs.mkdirSync(convDir, { recursive: true });
    fs.mkdirSync(ramRoot, { recursive: true });

    const res = ensureRamdiskTasksJunction(convDir, 'conv-ram-1', ramRoot);
    assert.equal(res.linked, true);
    const tasksLink = path.join(convDir, '.system_generated', 'tasks');
    assert.equal(fs.lstatSync(tasksLink).isSymbolicLink(), true);

    fs.writeFileSync(path.join(tasksLink, 'task-1.log'), 'hello-ramdisk');
    assert.equal(fs.readFileSync(path.join(ramRoot, 'conv-ram-1', 'task-1.log'), 'utf8'), 'hello-ramdisk');
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Log compactor trims oversized file to head + circuit-breaker banner + tail', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-compact-'));
  try {
    const logPath = path.join(tmpRoot, 'task-99.log');
    const head = Buffer.from('HEAD_MARKER\n' + 'H'.repeat(70 * 1024));
    const middle = Buffer.alloc(1024 * 1024, 0x4d);
    const tail = Buffer.from('T'.repeat(70 * 1024) + '\nTAIL_MARKER');
    fs.writeFileSync(logPath, Buffer.concat([head, middle, tail]));

    const res = compactOversizedLogFile(logPath, { keepHeadKB: 64, keepTailKB: 64, killedInfo: 'PID 999' });
    assert.equal(res.compacted, true);
    assert.ok(res.finalBytes < 160 * 1024);
    const text = fs.readFileSync(logPath, 'utf8');
    assert.ok(text.startsWith('HEAD_MARKER\n'));
    assert.ok(text.endsWith('\nTAIL_MARKER'));
    assert.match(text, /AGY-SSD-GUARD CIRCUIT BREAKER/);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Layer 3 Watchdog daemon kills isolated runaway child shell and compacts bloated log', async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-e2e-'));
  let runawayChild = null;
  let daemonProc = null;
  let childExited = false;
  try {
    const agRoot = path.join(tmpRoot, 'ag');
    const dataDir = path.join(agRoot, 'agy-ssd-guard');
    const convDir = path.join(agRoot, 'brain', 'conv-runaway');
    const tasksDir = path.join(convDir, '.system_generated', 'tasks');
    fs.mkdirSync(tasksDir, { recursive: true });
    const logPath = path.join(tasksDir, 'task-77.log');

    // Spawn a dummy runaway shell child whose parent is THIS test process (simulated language_server).
    // On POSIX, use `; echo done` to defeat macOS bash tail-call `exec` into `sleep`, and `detached: true` for group kill.
    runawayChild = process.platform === 'win32'
      ? spawn('powershell.exe', ['-NoProfile', '-Command', 'Start-Sleep -Seconds 60'], { windowsHide: true })
      : spawn('sh', ['-c', 'sleep 60; echo done'], { detached: true, stdio: 'ignore' });
    runawayChild.once('exit', () => { childExited = true; });
    assert.ok(runawayChild.pid > 0);

    // Seed initial 2.2 MB log file
    const payload2MB = Buffer.alloc(2.2 * 1024 * 1024, 0x58);
    fs.writeFileSync(logPath, payload2MB);

    // Start isolated watchdog daemon watching ONLY tmpRoot and parent=process.pid with 1.5 MB threshold & 600ms poll
    const daemonScript = path.join(__dirname, '..', 'src', 'watchdog-daemon.cjs');
    daemonProc = spawn(process.execPath, [daemonScript], {
      windowsHide: true,
      stdio: 'ignore',
      env: {
        ...process.env,
        AGY_SSD_GUARD_AG_ROOT: agRoot,
        AGY_SSD_GUARD_DATA_DIR: dataDir,
        AGY_SSD_GUARD_PARENT_PID: String(process.pid),
        AGY_SSD_GUARD_MAX_MB: '1.5',
        AGY_SSD_GUARD_HARD_MB: '50',
        AGY_SSD_GUARD_POLL_MS: '600',
        AGY_SSD_GUARD_HEAD_KB: '64',
        AGY_SSD_GUARD_TAIL_KB: '64',
      },
    });

    // Wait 900ms for daemon poll #1 to record initial mtime, then simulate 1s full-buffer rewrite
    await new Promise((r) => setTimeout(r, 900));
    fs.writeFileSync(logPath, Buffer.concat([payload2MB, Buffer.from('\nREWRITE_TICK_1\n')]));

    // Poll up to 8s for runawayChild death + log compaction + incident entry
    const deadline = Date.now() + 8000;
    const incidentsPath = path.join(dataDir, 'incidents.jsonl');
    while (Date.now() < deadline) {
      if (fs.existsSync(incidentsPath)) break;
      await new Promise((r) => setTimeout(r, 300));
    }

    assert.equal(fs.existsSync(incidentsPath), true, 'incident record should be written');
    const incident = JSON.parse(fs.readFileSync(incidentsPath, 'utf8').trim().split(/\r?\n/)[0]);
    assert.equal(incident.killedPid, runawayChild.pid, `unexpected incident: ${JSON.stringify(incident)}`);
    assert.equal(incident.compacted, true);

    // Allow libuv a moment to reap SIGCHLD so XNU zombie processes clear before liveness check
    for (let i = 0; i < 10 && !childExited && isProcessAlive(runawayChild.pid); i += 1) {
      await new Promise((r) => setTimeout(r, 50));
    }
    assert.equal(childExited || !isProcessAlive(runawayChild.pid), true, 'runaway child process should be terminated');

    const compactedSize = fs.statSync(logPath).size;
    assert.ok(compactedSize < 200 * 1024, `expected compacted size < 200KB, got ${compactedSize}`);
  } finally {
    if (daemonProc && isProcessAlive(daemonProc.pid)) {
      try { process.kill(daemonProc.pid); } catch { /* ignore */ }
    }
    if (runawayChild && !childExited && isProcessAlive(runawayChild.pid)) {
      if (process.platform !== 'win32') {
        try { process.kill(-runawayChild.pid, 'SIGKILL'); } catch { /* ignore */ }
      }
      try { process.kill(runawayChild.pid, 'SIGKILL'); } catch { /* ignore */ }
    }
    await new Promise((r) => setTimeout(r, 300));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Literal hooks.json command executes via cmd/sh from arbitrary cwd over piped stdin', () => {
  const hooksJson = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'hooks.json'), 'utf8'));
  const preToolCmd = hooksJson['agy-ssd-guard'].PreToolUse[0].hooks[0].command;
  const pluginRoot = path.join(__dirname, '..');
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-cmdtest-'));
  try {
    fs.writeFileSync(path.join(tmpData, 'watchdog.pid.json'), JSON.stringify({ pid: process.pid, version: GUARD_VERSION }));
    const payload = JSON.stringify({
      hookEventName: 'PreToolUse',
      toolCall: { name: 'run_command', args: { CommandLine: 'npm run dev', IsDaemon: true } },
    });
    const res = spawnSync(preToolCmd, {
      shell: true,
      cwd: os.tmpdir(),
      input: payload,
      encoding: 'utf8',
      env: {
        ...process.env,
        PLUGIN_ROOT: pluginRoot,
        AGY_SSD_GUARD_DATA_DIR: tmpData,
      },
    });
    assert.equal(res.status, 0, `stderr: ${res.stderr}`);
    const parsed = JSON.parse(res.stdout.trim());
    assert.equal(parsed.decision, 'deny');
  } finally {
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
});

test('classifyProbeResult distinguishes fixed, still_affected, and inconclusive', () => {
  const fixed = classifyProbeResult({ payloadMB: 2.0, ticksDeltaMB: 0.2, totalDeltaMB: 2.3 });
  assert.equal(fixed.verdict, 'fixed');
  assert.equal(fixed.amplificationRatio, 1.15);

  const affected = classifyProbeResult({ payloadMB: 2.0, ticksDeltaMB: 14.1, totalDeltaMB: 16.6 });
  assert.equal(affected.verdict, 'still_affected');
  assert.equal(affected.amplificationRatio, 8.3);

  const borderline = classifyProbeResult({ payloadMB: 2.0, ticksDeltaMB: 3.0, totalDeltaMB: 5.6 });
  assert.equal(borderline.verdict, 'inconclusive');
  assert.equal(borderline.amplificationRatio, 2.8);
});

test('Upgrade auto-probe triggers once on lsFingerprint change, honors cooldown, and stays silent once matched', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-upgrade-'));
  try {
    const agRoot = path.join(tmpRoot, 'ag');
    const dataDir = path.join(agRoot, 'agy-ssd-guard');
    const convDir = path.join(agRoot, 'brain', 'conv-up-1');
    const installDir = path.join(tmpRoot, 'install');
    const lsDir = path.join(installDir, 'resources', 'bin');
    fs.mkdirSync(convDir, { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(lsDir, { recursive: true });

    const lsName = process.platform === 'win32' ? 'language_server.exe' : 'language_server';
    const lsExe = path.join(lsDir, lsName);
    fs.writeFileSync(lsExe, 'mock-ls-v241');

    fs.writeFileSync(
      path.join(dataDir, 'watchdog.pid.json'),
      JSON.stringify({ pid: process.pid, version: GUARD_VERSION })
    );
    fs.writeFileSync(
      path.join(dataDir, 'checked-version.json'),
      JSON.stringify({ appVersion: '2.40.0', lsFingerprint: '100:100', status: 'still_affected' })
    );

    const env = {
      ...process.env,
      AGY_SSD_GUARD_AG_ROOT: agRoot,
      AGY_SSD_GUARD_DATA_DIR: dataDir,
      AGY_SSD_GUARD_INSTALL_DIR: installDir,
      AGY_SSD_GUARD_APP_VERSION: '2.41.0',
    };

    // invocationNum = 1 -> ignored
    const followUp = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 1, conversationId: 'conv-up-1', artifactDirectoryPath: convDir },
      env
    );
    assert.deepEqual(followUp, {});

    // invocationNum = 0 -> injects upgrade probe instruction without metadata/terminationBehavior
    const firstTurn = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, conversationId: 'conv-up-1', artifactDirectoryPath: convDir },
      env
    );
    assert.equal(firstTurn.injectSteps.length, 1);
    const sysMsg = firstTurn.injectSteps[0].systemMessage.systemMessage;
    assert.match(sysMsg, /2\.40\.0 -> 2\.41\.0/);
    assert.match(sysMsg, /upgrade-probe\.cjs/);
    assert.equal(firstTurn.injectSteps[0].systemMessage.metadata, undefined);
    assert.equal(firstTurn.terminationBehavior, undefined);

    // Immediate second invocationNum = 0 -> suppressed by 10-minute cooldown
    const cooldownTurn = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, conversationId: 'conv-up-1', artifactDirectoryPath: convDir },
      env
    );
    assert.deepEqual(cooldownTurn, {});

    // Once probe finishes and writes matching lsFingerprint -> silent
    const fp = getLanguageServerFingerprint(env);
    fs.writeFileSync(
      path.join(dataDir, 'checked-version.json'),
      JSON.stringify({ appVersion: '2.41.0', lsFingerprint: fp.lsFingerprint, status: 'fixed' })
    );
    const matchedTurn = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, conversationId: 'conv-up-1', artifactDirectoryPath: convDir },
      env
    );
    assert.deepEqual(matchedTurn, {});
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Layer 1 WaitMsBeforeAsync <= 1000 gate blocks unredirected bg launches and exempts self probes', () => {
  const blockedBg = evaluateRunCommand({
    CommandLine: 'python train.py --epochs 50',
    WaitMsBeforeAsync: 500,
  });
  assert.equal(blockedBg.decision, 'deny');
  assert.match(blockedBg.reason, /WaitMsBeforeAsync=500/);

  assert.equal(
    evaluateRunCommand({
      CommandLine: 'python train.py --epochs 50 > train.log 2>&1',
      WaitMsBeforeAsync: 500,
    }).decision,
    'allow'
  );

  assert.equal(
    evaluateRunCommand({
      CommandLine: 'python train.py --epochs 50',
      WaitMsBeforeAsync: 5000,
    }).decision,
    'allow'
  );

  assert.equal(
    evaluateRunCommand({
      CommandLine: 'node "C:/plugins/agy-ssd-guard/src/upgrade-probe.cjs" --run-probe',
      WaitMsBeforeAsync: 500,
    }).decision,
    'allow'
  );
  assert.equal(
    evaluateRunCommand({
      CommandLine: 'node src/hook-entry.cjs --status',
      WaitMsBeforeAsync: 500,
    }).decision,
    'allow'
  );
});

test('Layer 1 recursive search gate blocks unbounded & line-only-capped searches, allows bounded or quoted ones', () => {
  const deniedCmds = [
    'rg foo',
    'grep -rn foo .',
    'git grep foo',
    'findstr /s foo *',
    'Get-ChildItem -Recurse | Select-String foo',
  ];
  for (const cmd of deniedCmds) {
    assert.equal(
      evaluateRunCommand({ CommandLine: cmd }).decision,
      'deny',
      `expected deny for unbounded search: ${cmd}`
    );
  }

  const headLineOnly = evaluateRunCommand({ CommandLine: 'grep -r foo . | head -n 60' });
  assert.equal(headLineOnly.decision, 'deny');
  assert.match(headLineOnly.reason, /head -n/);
  assert.match(headLineOnly.reason, /JSON/);

  const allowedCmds = [
    'rg --max-columns 300 --max-filesize 2M foo',
    'rg -l foo',
    'grep -rl foo .',
    'grep -r foo . | head -c 65536',
    'git grep -n foo | cut -c 1-200',
    'git grep -l foo',
    'findstr /s /m foo *',
    'Get-ChildItem -Recurse | Select-String foo -Quiet',
    'Get-ChildItem -Recurse | Select-String foo | ForEach-Object { $_.Line.Substring(0, 120) }',
    'rg foo > out.txt',
    'git commit -m "fix grep -r and rg"',
  ];
  for (const cmd of allowedCmds) {
    assert.equal(
      evaluateRunCommand({ CommandLine: cmd }).decision,
      'allow',
      `expected allow for bounded/safe search: ${cmd}`
    );
  }
});

test('Layer 2 PreInvocation uses tiered ladder with GB/hr estimate, deduplicates same tier, and escalates cleanly', () => {
  assert.equal(computeAlertBucket(9.9, 10), null);
  assert.equal(computeAlertBucket(10.0, 10), 10);
  assert.equal(computeAlertBucket(24.5, 10), 20);
  assert.equal(estimateGbPerHour(32), 112.5);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-tier-'));
  try {
    const agRoot = path.join(tmpRoot, 'ag');
    const dataDir = path.join(agRoot, 'agy-ssd-guard');
    const convDir = path.join(agRoot, 'brain', 'conv-tier-1');
    const tasksDir = path.join(convDir, '.system_generated', 'tasks');
    fs.mkdirSync(tasksDir, { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(
      path.join(dataDir, 'watchdog.pid.json'),
      JSON.stringify({ pid: process.pid, version: GUARD_VERSION })
    );

    const logFile = path.join(tasksDir, 'task-42.log');
    fs.writeFileSync(logFile, Buffer.alloc(10 * 1024 * 1024, 0x41));

    const env = {
      ...process.env,
      AGY_SSD_GUARD_AG_ROOT: agRoot,
      AGY_SSD_GUARD_DATA_DIR: dataDir,
      AGY_SSD_GUARD_WARN_MB: '10',
      AGY_SSD_GUARD_MAX_MB: '64',
    };

    const at10MB = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, conversationId: 'conv-tier-1', artifactDirectoryPath: convDir },
      env
    );
    assert.equal(at10MB.injectSteps.length, 1);
    const msg10 = at10MB.injectSteps[0].systemMessage.systemMessage;
    assert.match(msg10, /GB\/hr/);
    assert.match(msg10, /10 MB/);
    assert.equal(at10MB.injectSteps[0].systemMessage.metadata, undefined);
    assert.equal(at10MB.terminationBehavior, undefined);

    // Grow to 15 MB (same 10 MB bucket) -> deduplicated
    fs.writeFileSync(logFile, Buffer.alloc(15 * 1024 * 1024, 0x41));
    assert.deepEqual(
      dispatchHookPayload(
        { hookEventName: 'PreInvocation', invocationNum: 0, conversationId: 'conv-tier-1', artifactDirectoryPath: convDir },
        env
      ),
      {}
    );

    // Cross 20 MB tier -> escalates
    fs.writeFileSync(logFile, Buffer.alloc(21 * 1024 * 1024, 0x42));
    const at21MB = dispatchHookPayload(
      { hookEventName: 'PreInvocation', invocationNum: 0, conversationId: 'conv-tier-1', artifactDirectoryPath: convDir },
      env
    );
    assert.equal(at21MB.injectSteps.length, 1);
    assert.match(at21MB.injectSteps[0].systemMessage.systemMessage, /20 MB/);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('auditAllTaskLogs and cleanStaleTaskLogs preserve DBs/transcripts/active logs and delete only stale oversized task logs', () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'agy-ssd-guard-audit-'));
  try {
    const agRoot = path.join(tmpRoot, 'ag');
    const dataDir = path.join(agRoot, 'agy-ssd-guard');
    const convA = path.join(agRoot, 'brain', 'conv-a');
    const tasksA = path.join(convA, '.system_generated', 'tasks');
    const convDirDb = path.join(agRoot, 'conversations');
    fs.mkdirSync(tasksA, { recursive: true });
    fs.mkdirSync(convDirDb, { recursive: true });

    const staleBig = path.join(tasksA, 'task-101.log');
    const staleSmall = path.join(tasksA, 'task-102.log');
    const activeBig = path.join(tasksA, 'task-103.log');
    const nonMatching = path.join(tasksA, 'notes.log');
    const transcript = path.join(convA, 'transcript.jsonl');
    const stateDb = path.join(convA, 'state.vscdb');
    const convDb = path.join(convDirDb, 'main.db');

    fs.writeFileSync(staleBig, Buffer.alloc(6 * 1024 * 1024, 0x41));
    fs.writeFileSync(staleSmall, Buffer.alloc(1 * 1024 * 1024, 0x42));
    fs.writeFileSync(activeBig, Buffer.alloc(7 * 1024 * 1024, 0x43));
    fs.writeFileSync(nonMatching, Buffer.alloc(6 * 1024 * 1024, 0x44));
    fs.writeFileSync(transcript, 'keep-transcript');
    fs.writeFileSync(stateDb, 'keep-vscdb');
    fs.writeFileSync(convDb, 'keep-conv-db');

    const nowMs = Date.now();
    const oldTime = new Date(nowMs - 48 * 3600 * 1000);
    fs.utimesSync(staleBig, oldTime, oldTime);
    fs.utimesSync(staleSmall, oldTime, oldTime);
    fs.utimesSync(nonMatching, oldTime, oldTime);

    let symlinkCreated = false;
    const linkLog = path.join(tasksA, 'task-999.log');
    try {
      fs.symlinkSync(nonMatching, linkLog, 'file');
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode may forbid file symlinks
    }

    const env = { ...process.env, AGY_SSD_GUARD_AG_ROOT: agRoot, AGY_SSD_GUARD_DATA_DIR: dataDir };
    const audit = auditAllTaskLogs(env, nowMs);
    assert.equal(audit.totalFiles, 3);
    assert.equal(audit.buckets.ge5MB, 2);
    assert.equal(audit.buckets.ge1MB, 3);
    assert.equal(audit.activeCount, 1);
    assert.ok(audit.topLogs[0].estGbPerHr > 0);

    // Dry run default must NOT delete anything
    const dryRun = cleanStaleTaskLogs({ minMB: 5, olderThanHours: 24 }, env, nowMs);
    assert.equal(dryRun.dryRun, true);
    assert.equal(dryRun.matchedCount, 1);
    assert.equal(dryRun.deletedCount, 0);
    assert.equal(fs.existsSync(staleBig), true);

    // Apply deletes ONLY staleBig
    const applied = cleanStaleTaskLogs({ minMB: 5, olderThanHours: 24, apply: true }, env, nowMs);
    assert.equal(applied.dryRun, false);
    assert.equal(applied.matchedCount, 1);
    assert.equal(applied.deletedCount, 1);
    assert.equal(fs.existsSync(staleBig), false);
    assert.equal(fs.existsSync(staleSmall), true);
    assert.equal(fs.existsSync(activeBig), true);
    assert.equal(fs.existsSync(nonMatching), true);
    assert.equal(fs.existsSync(transcript), true);
    assert.equal(fs.existsSync(stateDb), true);
    assert.equal(fs.existsSync(convDb), true);
    if (symlinkCreated) {
      assert.equal(fs.lstatSync(linkLog).isSymbolicLink(), true);
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Manifests, hooks.json, and /agy-ssd-guard skill satisfy schema and version alignment', () => {
  const rootDir = path.join(__dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
  const plugin = JSON.parse(fs.readFileSync(path.join(rootDir, 'plugin.json'), 'utf8'));
  const hooks = JSON.parse(fs.readFileSync(path.join(rootDir, 'hooks.json'), 'utf8'));
  const skillPath = path.join(rootDir, 'skills', 'agy-ssd-guard', 'SKILL.md');

  assert.equal(pkg.version, GUARD_VERSION);
  assert.equal(plugin.version, GUARD_VERSION);
  assert.match(plugin.$schema, /antigravity\.google\/schemas/);
  assert.equal(Array.isArray(plugin.suggestedPrompts) && plugin.suggestedPrompts.length >= 2, true);
  assert.ok(hooks['agy-ssd-guard']?.SessionStart);
  assert.ok(hooks['agy-ssd-guard']?.PreInvocation);
  assert.ok(hooks['agy-ssd-guard']?.PreToolUse);
  assert.equal(fs.existsSync(skillPath), true);
});

test('parsePosixPsOutput handles macOS /bin/sh paths, login shells, and space-containing .app paths', () => {
  const sample = [
    '  101     1 /Applications/Google Antigravity.app/Contents/Resources/bin/language_server --stdio',
    '  202   101 /bin/sh -c sleep 60; echo done',
    '  203   101 -zsh',
    '  204   101 /opt/homebrew/bin/node /Users/dev/mcp-server.mjs',
  ].join('\n');

  const rows = parsePosixPsOutput(sample);
  assert.equal(rows.length, 4);
  assert.equal(rows[0].name, 'language_server');
  assert.equal(rows[1].name, 'sh');
  assert.equal(rows[2].name, 'zsh');
  assert.equal(rows[3].name, 'node');

  assert.equal(selectRunawayChildProcess(rows.slice(1), 0, ''), null);
  const byHint = selectRunawayChildProcess(rows.slice(1), 0, 'sleep 60; echo done');
  assert.equal(byHint?.pid, 202);
  const singleShell = selectRunawayChildProcess([rows[1], rows[3]], 0, '');
  assert.equal(singleShell?.pid, 202);
});

test('classifyProbeResult median per-tick detector handles noisy checkpoints cleanly without false positives', () => {
  // v2.41.1 noisy long-conversation pattern (4.0 MB payload, 3 clean ticks + 2 background checkpoint flushes) -> FIXED
  const v241Fixed = classifyProbeResult({
    payloadMB: 4.0,
    ticksDeltaMB: 4.382,
    totalDeltaMB: 8.85,
    tickDeltasMB: [0.156, 0.156, 2.286, 1.628, 0.156],
  });
  assert.equal(v241Fixed.verdict, 'fixed');
  assert.equal(v241Fixed.medianTickMB, 0.156);
  assert.equal(v241Fixed.fullRewriteTicks, 0);

  // v2.40.0 unpatched pattern -> STILL_AFFECTED
  const unpatched = classifyProbeResult({
    payloadMB: 4.0,
    ticksDeltaMB: 21.3,
    totalDeltaMB: 25.8,
    tickDeltasMB: [4.2, 4.1, 4.5, 4.3, 4.2],
  });
  assert.equal(unpatched.verdict, 'still_affected');

  // Single full-buffer rewrite spike -> INCONCLUSIVE (must NOT falsely report fixed)
  const singleSpike = classifyProbeResult({
    payloadMB: 4.0,
    ticksDeltaMB: 4.924,
    totalDeltaMB: 9.2,
    tickDeltasMB: [0.156, 0.156, 4.3, 0.156, 0.156],
  });
  assert.equal(singleSpike.verdict, 'inconclusive');
});
