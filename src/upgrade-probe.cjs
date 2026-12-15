'use strict';

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {
  classifyProbeResult,
  getLanguageServerFingerprint,
  readAntigravityAppVersion,
  resolveGuardDataDir,
  writeJsonAtomic,
} = require('./guard-core.cjs');

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function writeStdoutAsync(text) {
  return new Promise((resolve) => {
    process.stdout.write(text, () => resolve());
  });
}

function readLinuxProcStat(pid) {
  const raw = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
  const rparen = raw.lastIndexOf(')');
  if (rparen === -1) return null;
  const comm = raw.slice(raw.indexOf('(') + 1, rparen);
  const rest = raw.slice(rparen + 2).split(/\s+/);
  return { comm, ppid: Number(rest[1] || 0) };
}

function readLinuxWriteBytes(pid) {
  try {
    const raw = fs.readFileSync(`/proc/${pid}/io`, 'utf8');
    const m = raw.match(/^write_bytes:\s*(\d+)/m);
    return m ? Number(m[1]) : -1;
  } catch {
    return -1;
  }
}

function findHostingLanguageServerPid() {
  if (process.platform === 'linux') {
    try {
      let cur = process.pid;
      let lsPid = 0;
      for (let i = 0; i < 16; i += 1) {
        const st = readLinuxProcStat(cur);
        if (!st) break;
        if (st.comm.includes('language_server')) {
          lsPid = cur;
          break;
        }
        if (st.ppid <= 1 || st.ppid === cur) break;
        cur = st.ppid;
      }
      if (lsPid > 0) {
        return { lsPid, writeBytes: readLinuxWriteBytes(lsPid) };
      }
    } catch {
      // fall through
    }
    return { lsPid: 0, writeBytes: -1 };
  }

  if (process.platform !== 'win32') return { lsPid: 0, writeBytes: -1 };
  const psScript =
    `$all = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, WriteTransferCount); ` +
    `$map = @{}; foreach ($p in $all) { $map[[int]$p.ProcessId] = $p }; ` +
    `$cur = ${process.pid}; $lsPid = 0; ` +
    `for ($i = 0; $i -lt 16; $i++) { ` +
    `  if (-not $map.ContainsKey($cur)) { break }; ` +
    `  $node = $map[$cur]; ` +
    `  if ($node.Name -match '^language_server') { $lsPid = [int]$node.ProcessId; break }; ` +
    `  $nxt = [int]$node.ParentProcessId; ` +
    `  if ($nxt -le 0 -or $nxt -eq $cur) { break }; ` +
    `  $cur = $nxt ` +
    `}; ` +
    `if ($lsPid -eq 0) { ` +
    `  $fb = $all | Where-Object { $_.Name -match '^language_server' } | Sort-Object WriteTransferCount -Descending | Select-Object -First 1; ` +
    `  if ($fb) { $lsPid = [int]$fb.ProcessId } ` +
    `}; ` +
    `$w = if ($lsPid -gt 0 -and $map.ContainsKey($lsPid)) { [int64]$map[$lsPid].WriteTransferCount } else { -1 }; ` +
    `[PSCustomObject]@{ lsPid = $lsPid; writeBytes = $w } | ConvertTo-Json -Compress`;
  try {
    const out = execFileSync(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', psScript],
      { encoding: 'utf8', timeout: 8000, windowsHide: true }
    ).trim();
    const parsed = JSON.parse(out);
    return {
      lsPid: Number(parsed.lsPid || 0),
      writeBytes: Number(parsed.writeBytes ?? -1),
    };
  } catch {
    return { lsPid: 0, writeBytes: -1 };
  }
}

function queryWriteBytes(lsPid) {
  if (lsPid <= 0) return -1;
  if (process.platform === 'linux') return readLinuxWriteBytes(lsPid);
  if (process.platform !== 'win32') return -1;
  try {
    const out = execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `(Get-CimInstance Win32_Process -Filter "ProcessId=${lsPid}").WriteTransferCount`,
      ],
      { encoding: 'utf8', timeout: 5000, windowsHide: true }
    ).trim();
    const val = Number(out);
    return Number.isFinite(val) ? val : -1;
  } catch {
    return -1;
  }
}

async function runUpgradeProbe() {
  const env = process.env;
  const dataDir = resolveGuardDataDir(env);
  const checkedPath = path.join(dataDir, 'checked-version.json');
  const fp = getLanguageServerFingerprint(env);
  const appVersion = fp ? readAntigravityAppVersion(fp.installDir, env) : 'unknown';

  // Ensure run_command(WaitMsBeforeAsync=500) transitions to background task-*.log before emitting probe payload
  await sleepMs(1200);

  const host = findHostingLanguageServerPid();
  if (host.lsPid <= 0 || host.writeBytes < 0) {
    const record = {
      appVersion,
      lsFingerprint: fp ? fp.lsFingerprint : '',
      status: 'inconclusive',
      amplificationRatio: 0,
      payloadMB: 2.0,
      initialDeltaMB: 0,
      ticksDeltaMB: 0,
      totalDeltaMB: 0,
      lsPid: host.lsPid,
      reason: 'language_server_process_counter_unavailable',
      checkedAt: new Date().toISOString(),
      probePromptedFingerprint: '',
      probePromptedAtMs: 0,
    };
    writeJsonAtomic(checkedPath, record);
    await writeStdoutAsync(
      `\n=== AGY_SSD_GUARD_UPGRADE_PROBE ===\nVERDICT=INCONCLUSIVE\n${JSON.stringify(record)}\n`
    );
    return;
  }

  const w0 = host.writeBytes;
  const payloadMB = 4.0;
  const line = `${'P'.repeat(1023)}\n`; // 1024 bytes * 4096 = exact 4.000 MB
  const payload = line.repeat(4096);

  await writeStdoutAsync(payload);
  await sleepMs(2000);
  const w1 = queryWriteBytes(host.lsPid);

  let prevW = w1;
  let wFinal = w1;
  const tickDeltasMB = [];
  for (let i = 1; i <= 5; i += 1) {
    await writeStdoutAsync(`PROBE_TICK_${i}\n`);
    await sleepMs(1600);
    const wi = queryWriteBytes(host.lsPid);
    if (wi >= 0) {
      if (prevW >= 0 && wi >= prevW) {
        tickDeltasMB.push(Number(((wi - prevW) / (1024 * 1024)).toFixed(3)));
      }
      prevW = wi;
      wFinal = wi;
    }
  }

  const validCounters = w1 >= w0 && wFinal >= w1;
  const initialDeltaMB = validCounters ? Number(((w1 - w0) / (1024 * 1024)).toFixed(3)) : 0;
  const ticksDeltaMB = validCounters ? Number(((wFinal - w1) / (1024 * 1024)).toFixed(3)) : 0;
  const totalDeltaMB = validCounters ? Number(((wFinal - w0) / (1024 * 1024)).toFixed(3)) : 0;

  const classified = validCounters
    ? classifyProbeResult({ payloadMB, initialDeltaMB, ticksDeltaMB, totalDeltaMB, tickDeltasMB })
    : { verdict: 'inconclusive', amplificationRatio: 0, medianTickMB: null };

  const record = {
    appVersion,
    lsFingerprint: fp ? fp.lsFingerprint : '',
    status: classified.verdict,
    amplificationRatio: classified.amplificationRatio,
    payloadMB,
    initialDeltaMB,
    ticksDeltaMB,
    totalDeltaMB,
    tickDeltasMB,
    medianTickMB: classified.medianTickMB ?? null,
    lsPid: host.lsPid,
    checkedAt: new Date().toISOString(),
    probePromptedFingerprint: '',
    probePromptedAtMs: 0,
  };
  writeJsonAtomic(checkedPath, record);

  await writeStdoutAsync(
    `\n=== AGY_SSD_GUARD_UPGRADE_PROBE ===\n` +
      `VERDICT=${classified.verdict.toUpperCase()}\n` +
      `${JSON.stringify(record)}\n`
  );
}

if (require.main === module) {
  runUpgradeProbe().catch((err) => {
    process.stdout.write(
      `\n=== AGY_SSD_GUARD_UPGRADE_PROBE ===\nVERDICT=INCONCLUSIVE\n${JSON.stringify({ error: String(err?.message || err) })}\n`
    );
    process.exitCode = 1;
  });
}

module.exports = { runUpgradeProbe };
