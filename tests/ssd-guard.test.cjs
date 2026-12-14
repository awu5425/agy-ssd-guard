'use strict';

const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const {
  GUARD_VERSION,
  classifyProbeResult,
  compactOversizedLogFile,
  ensureRamdiskTasksJunction,
  evaluateRunCommand,
  getLanguageServerFingerprint,
  hasOutputRedirection,
  isProcessAlive,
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
  try {
    const agRoot = path.join(tmpRoot, 'ag');
    const dataDir = path.join(agRoot, 'agy-ssd-guard');
    const convDir = path.join(agRoot, 'brain', 'conv-runaway');
    const tasksDir = path.join(convDir, '.system_generated', 'tasks');
    fs.mkdirSync(tasksDir, { recursive: true });
    const logPath = path.join(tasksDir, 'task-77.log');

    // Spawn a dummy runaway shell child whose parent is THIS test process (simulated language_server)
    runawayChild = process.platform === 'win32'
      ? spawn('powershell.exe', ['-NoProfile', '-Command', 'Start-Sleep -Seconds 60'], { windowsHide: true })
      : spawn('sh', ['-c', 'sleep 60']);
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

    assert.equal(isProcessAlive(runawayChild.pid), false, 'runaway child process should be terminated');
    assert.equal(fs.existsSync(incidentsPath), true, 'incident record should be written');
    const incident = JSON.parse(fs.readFileSync(incidentsPath, 'utf8').trim().split(/\r?\n/)[0]);
    assert.equal(incident.killedPid, runawayChild.pid);
    assert.equal(incident.compacted, true);

    const compactedSize = fs.statSync(logPath).size;
    assert.ok(compactedSize < 200 * 1024, `expected compacted size < 200KB, got ${compactedSize}`);
  } finally {
    if (daemonProc && isProcessAlive(daemonProc.pid)) {
      try { process.kill(daemonProc.pid); } catch { /* ignore */ }
    }
    if (runawayChild && isProcessAlive(runawayChild.pid)) {
      try { process.kill(runawayChild.pid); } catch { /* ignore */ }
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
