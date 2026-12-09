#!/usr/bin/env node
// Command line entry point:
//   node src/cli.js demo                 # curated narrative replay
//   node src/cli.js acceptance [--scale test|full] [--json]
//   node src/cli.js replay  [--scale ...] [--json]   (alias of acceptance)

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runAcceptance } from './acceptance.js';
import { runScenario } from './simulator.js';
import { buildDemoEvents } from './replay.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '..');
const reportPath = path.join(repoRoot, 'artifacts', 'long-replay-report.json');

function parseArgs(argv) {
  const args = { command: argv[0] ?? 'demo', json: false, scale: 'full' };
  for (const arg of argv.slice(1)) {
    if (arg === '--json') args.json = true;
    else if (arg.startsWith('--scale=')) args.scale = arg.slice('--scale='.length);
    else if (arg === '--scale') args._scaleNext = true;
    else if (args._scaleNext) {
      args.scale = arg;
      args._scaleNext = false;
    }
  }
  return args;
}

function gateLine(label, gate, formatValue) {
  const mark = gate.pass ? 'PASS' : 'FAIL';
  const value = formatValue ? formatValue(gate) : '';
  return `  [${mark}] ${label} ${value}`;
}

export function formatAcceptanceReport(report) {
  const lines = [];
  lines.push('PAWS timestamp rollover - long-replay acceptance');
  lines.push(`overall: ${report.ok ? 'PASS' : 'FAIL'}`);
  lines.push('');
  for (const pass of report.longReplay.passes) {
    const m = pass.metrics;
    lines.push(`== pass: ${pass.name} (seed ${pass.seed}, ${pass.packetCount} packets) ==`);
    lines.push(
      gateLine('correctness  expired-entered-window', pass.gates.correctness, (g) => `count=${g.staleEnteredWindow} (limit ${g.limit})`),
    );
    lines.push(
      gateLine('false-drop   normal traffic', pass.gates.falseDrop, (g) =>
        `rate=${(g.falseDropRate * 100).toFixed(5)}% (${g.falseDrops}/${g.validPackets}, limit < ${(g.limit * 100).toFixed(2)}%)`),
    );
    lines.push(
      gateLine('throughput   post-reboot / pre', pass.gates.throughputReboot, (g) =>
        g.ratio === null ? 'ratio=n/a' : `ratio=${(g.ratio * 100).toFixed(2)}% (limit >= ${(g.limit * 100).toFixed(0)}%)`),
    );
    lines.push(
      gateLine('throughput   post-NAT / pre', pass.gates.throughputNat, (g) =>
        g.ratio === null ? 'ratio=n/a' : `ratio=${(g.ratio * 100).toFixed(2)}% (limit >= ${(g.limit * 100).toFixed(0)}%)`),
    );
    lines.push(
      gateLine('memory       bounded model state', pass.gates.memory, (g) =>
        `retained=${g.retainedBytes}B (limit ${g.limitRetainedBytes}B), heapGrowth=${g.heapGrowthMb}MB, ring=${g.ringSize}, pending=${g.pendingExtents}, sent=${g.sentTimestamps}`),
    );
    lines.push(
      `       counters: accepted=${m.accepted} dropped=${m.dropped} stale=${m.staleTotal} staleAccepted=${m.staleAccepted} reasons=${JSON.stringify(m.reasons)}`,
    );
    lines.push('');
  }
  lines.push(
    `curated narrative: ${report.curated.ok ? 'PASS' : 'FAIL'} (${report.curated.packetChecks} expect checks, ${report.curated.staleTrapsRejected} stale traps rejected)`,
  );
  if (!report.curated.ok) {
    lines.push(`curated mismatches: ${JSON.stringify(report.curated.mismatches, null, 2)}`);
  }
  return lines.join('\n');
}

export function writeReportJson(report) {
  fs.mkdirSync(path.dirname(reportPath), { recursive: true });
  fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, 'utf8');
  return reportPath;
}

export function runDemoCommand() {
  const { results, connections } = runScenario(buildDemoEvents());
  for (const result of results) {
    if (result.type !== 'PACKET') {
      console.log(`[${String(result.now).padStart(4)}] ${result.type.padEnd(8)} ${result.key ?? ''} ${result.epoch ?? result.tsval ?? ''}`);
      continue;
    }
    const tags = [
      ...result.anomalies.map((a) => a.type),
      ...result.recovery.map((r) => `RECOVERY:${r.action}`),
    ];
    console.log(
      `[${String(result.now).padStart(4)}] PACKET   ${result.key} tsval=${String(result.tsval).padStart(10)} ` +
        `${result.accepted ? 'ACCEPT' : 'DROP  '} ${result.reason.padEnd(38)} win=${result.windowClass}` +
        (tags.length ? `  <- ${tags.join(', ')}` : ''),
    );
  }
  console.log('\nConnection summaries:');
  for (const conn of connections.values()) {
    const summary = conn.summary();
    console.log(
      `  ${summary.key}: state=${summary.state} epoch=${summary.epoch} tsRecent=${summary.tsRecent} ` +
        `rcvNext=${summary.rcvNext} accepted=${summary.stats.accepted} dropped=${summary.stats.dropped} ` +
        `rebaselines=${summary.stats.rebaselines} retained=${summary.retainedBytes}B`,
    );
  }
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.command === 'demo') {
    runDemoCommand();
    return 0;
  }
  if (args.command === 'acceptance' || args.command === 'replay') {
    const report = runAcceptance({ scale: args.scale });
    if (args.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      const savedPath = writeReportJson(report);
      console.log(formatAcceptanceReport(report));
      console.log(`\nJSON report written to ${path.relative(repoRoot, savedPath)}`);
    }
    return report.ok ? 0 : 3;
  }
  console.error(`unknown command: ${args.command} (expected demo | acceptance | replay)`);
  return 2;
}

const invokedDirectly = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (invokedDirectly) {
  process.exitCode = main();
}
