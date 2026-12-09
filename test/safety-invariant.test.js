import test from 'node:test';
import assert from 'node:assert/strict';
import { runPass } from '../src/acceptance.js';
import { REPLAY_PROFILES } from '../src/replay.js';

// Property-style checks across deterministic seeds: no matter how the
// generator shuffles duplicates/late segments/stragglers, the layered gates
// must reject every ground-truth expired packet and keep normal false drops
// under 0.1% with recovered throughput at/above 85%.

const SEEDS = [1, 42, 20261209, 999_999];

for (const seed of SEEDS) {
  test(`seed ${seed}: zero expired-in-window, false drop < 0.1%, throughput >= 85%`, () => {
    const config = {
      ...REPLAY_PROFILES.test,
      seed,
      prePackets: 6_000,
      postRebootPackets: 1_200,
      postNatPackets: 2_400,
      windowPackets: 600,
      settlePackets: 30,
    };
    const pass = runPass({ scale: config, labels: true, lifecycle: true, sampleMemory: false });
    assert.equal(pass.ok, true, JSON.stringify(pass.gates, null, 2));
    assert.equal(pass.metrics.staleEnteredWindow, 0);
    assert.equal(pass.metrics.staleAccepted, 0);
    assert.ok(pass.metrics.staleTotal > 50, `expected stale injections, got ${pass.metrics.staleTotal}`);
    assert.ok(pass.metrics.falseDropRate < 0.001);
    assert.ok(pass.gates.throughputReboot.ratio >= 0.85);
    assert.ok(pass.gates.throughputNat.ratio >= 0.85);
  });

  test(`seed ${seed}: epoch-stripped event-only mode keeps the same invariants`, () => {
    const config = {
      ...REPLAY_PROFILES.test,
      seed: seed + 7,
      prePackets: 6_000,
      postRebootPackets: 1_200,
      postNatPackets: 2_400,
      windowPackets: 600,
      settlePackets: 30,
    };
    const pass = runPass({ scale: config, labels: false, lifecycle: true, sampleMemory: false });
    assert.equal(pass.metrics.staleEnteredWindow, 0);
    assert.equal(pass.metrics.staleAccepted, 0);
    assert.ok(pass.metrics.falseDropRate < 0.001);
    assert.ok(pass.gates.throughputReboot.ratio >= 0.85);
    assert.ok(pass.gates.throughputNat.ratio >= 0.85);
  });
}

test('adversarial burst: many old-epoch stragglers immediately after reboot all rejected', () => {
  const config = {
    ...REPLAY_PROFILES.test,
    seed: 31337,
    prePackets: 2_000,
    postRebootPackets: 400,
    postNatPackets: 800,
    windowPackets: 100,
    settlePackets: 10,
    rebootStragglers: 200,
    natStragglers: 100,
    duplicateProb: 0,
    lateProb: 0,
    reorderProb: 0,
  };
  const pass = runPass({ scale: config, labels: true, lifecycle: true, sampleMemory: false });
  assert.equal(pass.metrics.staleAccepted, 0);
  assert.equal(pass.metrics.staleEnteredWindow, 0);
  assert.ok(pass.metrics.staleTotal >= 300);
  assert.equal(pass.metrics.falseDropRate, 0);
});
