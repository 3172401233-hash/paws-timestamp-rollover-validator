import test from 'node:test';
import assert from 'node:assert/strict';
import { PawsConnection, AnomalyType, VerdictReason } from '../src/paws.js';

const tuple = {
  srcIp: '203.0.113.5',
  srcPort: 443,
  dstIp: '192.0.2.20',
  dstPort: 51_000,
  protocol: 'tcp',
};

test('backward NAT offset shift causes one rebaseline and keeps flow alive', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 900_000, seq: 100, len: 50 }, 0);
  conn.handleNat({ offset: 0 }, 10_000);
  conn.handleNat({ offset: -500_000 }, 20_000);

  const shifted = conn.handlePacket({ tsval: 410_000, seq: 150, len: 50, expect: 'accept' }, 21_000);
  assert.equal(shifted.accepted, true);
  assert.equal(shifted.reason, VerdictReason.REBASELINE);
  assert.ok(shifted.anomalies.some((a) => a.type === AnomalyType.TIME_JUMP && a.cause === 'nat'));
  assert.ok(shifted.recovery.some((r) => r.action === 'REBASELINE_TS_RECENT'));
  assert.equal(conn.tsRecent, 410_000);

  const followUp = conn.handlePacket({ tsval: 411_000, seq: 200, len: 50 }, 22_000);
  assert.equal(followUp.accepted, true);
  assert.equal(conn.state, 'ESTABLISHED');
  assert.equal(conn.stats.dropped, 0);
});

test('forward NAT offset shift is accepted and annotated without recovery', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 100_000, seq: 100, len: 50 }, 0);
  conn.handleNat({ offset: 2_000_000 }, 10_000);

  const res = conn.handlePacket({ tsval: 2_110_000, seq: 150, len: 50 }, 11_000);
  assert.equal(res.accepted, true);
  assert.equal(res.reason, VerdictReason.ACCEPT);
  assert.ok(res.anomalies.some((a) => a.type === AnomalyType.NAT_OFFSET_SHIFT));
  assert.equal(res.recovery.length, 0);
  assert.equal(conn.stats.rebaselines, 0);
});

test('unannounced large backward jump is inferred as a clock/offset reset', () => {
  const conn = new PawsConnection(tuple, { jumpTriggerTicks: 10_000 });
  conn.handlePacket({ tsval: 1_000_000, seq: 100, len: 100 }, 0);
  const jump = conn.handlePacket({ tsval: 100, seq: 200, len: 100 }, 1_000);
  assert.equal(jump.accepted, true);
  assert.equal(jump.reason, VerdictReason.REBASELINE);
  assert.ok(jump.anomalies.some((a) => a.cause === 'INFERRED_JUMP'));
  assert.equal(conn.tsRecent, 100);
});

test('small unannounced backward move stays a correct PAWS drop', () => {
  const conn = new PawsConnection(tuple, { jumpTriggerTicks: 10_000 });
  conn.handlePacket({ tsval: 10_000, seq: 100, len: 100 }, 0);
  const late = conn.handlePacket({ tsval: 9_990, seq: 200, len: 100 }, 100);
  assert.equal(late.accepted, false);
  assert.equal(late.reason, VerdictReason.PAWS_OLD);
  assert.equal(conn.stats.rebaselines, 0);
});

test('PAWS can be disabled for pure window experiments', () => {
  const conn = new PawsConnection(tuple, { paws: false });
  conn.handlePacket({ tsval: 1_000_000, seq: 100, len: 100 }, 0);
  const back = conn.handlePacket({ tsval: 10, seq: 200, len: 100 }, 1);
  assert.equal(back.accepted, true);
  assert.equal(back.reason, VerdictReason.ACCEPT);
});
