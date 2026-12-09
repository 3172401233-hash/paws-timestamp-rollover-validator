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

test('genuinely late packet with small backward TS move is dropped by PAWS', () => {
  const conn = new PawsConnection(tuple, { jumpTriggerTicks: 10_000 });
  conn.handlePacket({ tsval: 10_000, seq: 100, len: 50 }, 0);
  conn.handlePacket({ tsval: 20_000, seq: 150, len: 50 }, 10_000);

  const late = conn.handlePacket({ tsval: 15_000, seq: 200, len: 30, expect: 'drop' }, 12_000);
  assert.equal(late.accepted, false);
  assert.equal(late.reason, VerdictReason.PAWS_OLD);
  assert.ok(late.anomalies.some((a) => a.type === AnomalyType.LATE_PACKET));
  assert.equal(late.recovery.length, 0);
  assert.equal(conn.stats.rebaselines, 0);
  assert.equal(conn.tsRecent, 20_000);
});

test('old sequence segment is rejected by the window before PAWS', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 1_000_000, seq: 10_000, len: 1000 }, 0);
  conn.handlePacket({ tsval: 1_001_000, seq: 11_000, len: 1000 }, 1000);

  // Late retransmission of an already-delivered range.
  const stale = conn.handlePacket({ tsval: 1_000_500, seq: 10_500, len: 1000, stale: true }, 5000);
  assert.equal(stale.accepted, false);
  assert.equal(stale.reason, VerdictReason.SEQ_OLD);
  assert.equal(stale.enteredWindow, false);
  assert.equal(conn.tsRecent, 1_001_000);
});

test('adjacent reordering does not cause false PAWS drops', () => {
  const conn = new PawsConnection(tuple);
  const a = conn.handlePacket({ tsval: 1000, seq: 1000, len: 100 }, 0);
  assert.equal(a.accepted, true);

  // Segment 2 arrives before segment 1's successor: newer TS, out-of-order seq.
  const later = conn.handlePacket({ tsval: 1200, seq: 1200, len: 100 }, 40);
  assert.equal(later.accepted, true);
  assert.equal(later.windowClass, 'in-window');
  // Out-of-order future segment is buffered but does not pull TS.Recent
  // forward; the baseline stays at the contiguous front (tsval 1000).
  assert.equal(conn.tsRecent, 1000);

  const earlier = conn.handlePacket({ tsval: 1100, seq: 1100, len: 100 }, 41);
  assert.equal(earlier.accepted, true);
  assert.equal(conn.window.rcvNext, 1300);
  assert.equal(conn.tsRecent, 1100);

  // The reordered pair produced zero drops.
  assert.equal(conn.stats.dropped, 0);
});

test('duplicate of a delivered segment is dropped as old', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 100, seq: 1, len: 100 }, 0);
  const dup = conn.handlePacket({ tsval: 101, seq: 1, len: 100, stale: true, kind: 'duplicate' }, 10);
  assert.equal(dup.accepted, false);
  assert.equal(dup.reason, VerdictReason.SEQ_OLD);
});
