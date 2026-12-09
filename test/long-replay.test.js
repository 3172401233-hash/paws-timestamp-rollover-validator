import test from 'node:test';
import assert from 'node:assert/strict';
import { runAcceptance } from '../src/acceptance.js';
import { GATE_LIMITS } from '../src/metrics.js';

// The acceptance run is the executable form of the task's four hard
// requirements. `test` scale still spans a 26-hour timestamp clock and
// replays ~90k segments per mode; `full` is the reported headline run.

function assertPassesAllGates(report, label) {
  assert.equal(report.ok, true, `${label} acceptance failed: ${JSON.stringify(
    report.longReplay.passes.map((pass) => ({ name: pass.name, gates: pass.gates })),
    null,
    2,
  )}`);
  for (const pass of report.longReplay.passes) {
    assert.equal(pass.gates.correctness.pass, true, `${pass.name}: correctness`);
    assert.equal(pass.metrics.staleEnteredWindow, 0, `${pass.name}: expired entered window`);
    assert.equal(pass.metrics.staleAccepted, 0, `${pass.name}: stale accepted`);
    assert.ok(
      pass.metrics.falseDropRate < GATE_LIMITS.maxFalseDropRate,
      `${pass.name}: false drop rate ${pass.metrics.falseDropRate}`,
    );
    assert.ok(
      pass.gates.throughputReboot.ratio >= GATE_LIMITS.minThroughputRatio,
      `${pass.name}: reboot throughput ratio ${pass.gates.throughputReboot.ratio}`,
    );
    assert.ok(
      pass.gates.throughputNat.ratio >= GATE_LIMITS.minThroughputRatio,
      `${pass.name}: NAT throughput ratio ${pass.gates.throughputNat.ratio}`,
    );
    assert.equal(pass.gates.memory.pass, true, `${pass.name}: memory gate`);
    assert.ok(pass.memory.retainedBytes <= GATE_LIMITS.maxRetainedBytes);
  }
  assert.equal(report.curated.ok, true, 'curated narrative mismatches');
}

test('long replay at test scale passes correctness/false-drop/throughput/memory gates in all modes', () => {
  const report = runAcceptance({ scale: 'test' });
  assertPassesAllGates(report, 'test-scale');

  const labeled = report.longReplay.passes[0];
  // The timeline really is longer than one day on the TS clock: pre phase
  // alone is 78_000 segments * 1200 ticks = 93.6M ms (~26 h).
  assert.ok(labeled.packetCount > 80_000);
  assert.equal(labeled.metrics.staleTotal > 500, true);
});

test('long replay at full scale passes every gate', () => {
  const report = runAcceptance({ scale: 'full' });
  assertPassesAllGates(report, 'full-scale');
  const labeled = report.longReplay.passes[0];
  assert.ok(labeled.packetCount > 130_000);
  assert.equal(labeled.metrics.falseDropRate, 0);
  assert.equal(labeled.gates.throughputReboot.ratio, 1);
  assert.equal(labeled.gates.throughputNat.ratio, 1);
});
