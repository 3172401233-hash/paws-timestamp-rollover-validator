import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { runScenario } from '../src/simulator.js';
import { validateEvents } from '../src/validator.js';
import { buildDemoEvents } from '../src/replay.js';

const tuple = {
  srcIp: '203.0.113.5',
  srcPort: 443,
  dstIp: '192.0.2.20',
  dstPort: 51_000,
  protocol: 'tcp',
};

test('runScenario drives every event type across multiple tuples', () => {
  const events = buildDemoEvents();
  const { results, connections } = runScenario(events);
  assert.equal(connections.size, 2);
  assert.ok(results.some((result) => result.type === 'CONNECT'));
  assert.ok(results.some((result) => result.type === 'SEND'));
  assert.ok(results.some((result) => result.type === 'REBOOT_EVENT'));
  assert.ok(results.some((result) => result.type === 'NAT_EVENT'));
  const packetCount = events.filter((event) => event.type === 'packet').length;
  assert.equal(results.filter((result) => result.type === 'PACKET').length, packetCount);
});

test('unknown event type and missing connection raise clear errors', () => {
  assert.throws(
    () => runScenario([{ type: 'connect', tuple }, { type: 'bogus', tuple }]),
    /unknown event type: bogus/,
  );
  assert.throws(() => runScenario([{ type: 'packet', tuple }]), /unknown connection/);
});

test('curated demo script has zero expectation mismatches', () => {
  const report = validateEvents(buildDemoEvents());
  assert.equal(report.score.erroneousDrops, 0, JSON.stringify(report.score.mismatches));
  assert.equal(report.score.erroneousAccepts, 0);
});

test('CLI acceptance runs end-to-end with --json and exits 0', () => {
  const cliPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'cli.js');
  const run = spawnSync(process.execPath, ['--expose-gc', cliPath, 'acceptance', '--scale', 'test', '--json'], {
    encoding: 'utf8',
    timeout: 120_000,
  });
  assert.equal(run.status, 0, `CLI failed: ${run.stderr || run.stdout.slice(-2000)}`);
  const report = JSON.parse(run.stdout);
  assert.equal(report.ok, true);
  assert.equal(report.longReplay.passes.length, 3);
});
