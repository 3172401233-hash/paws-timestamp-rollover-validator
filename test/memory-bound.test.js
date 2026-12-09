import test from 'node:test';
import assert from 'node:assert/strict';
import { PawsConnection } from '../src/paws.js';

const tuple = {
  srcIp: '10.0.0.9',
  srcPort: 1234,
  dstIp: '10.0.0.10',
  dstPort: 443,
  protocol: 'tcp',
};

test('model resident state is bounded after 200k packets and does not grow with duration', () => {
  const conn = new PawsConnection(tuple, {
    maxRing: 256,
    maxSentTimestamps: 1_024,
    maxPending: 1_024,
  });
  let retainedAt50k = 0;

  for (let i = 0; i < 200_000; i += 1) {
    const now = i * 10;
    conn.markSent(now); // one-way flow with no TSecr echoes
    conn.handlePacket({ tsval: i * 40, tsecr: 0, seq: i * 1000, len: 1000 }, now);
    if (i === 49_999) {
      retainedAt50k = conn.approxRetainedBytes();
    }
  }

  const summary = conn.summary();
  assert.equal(conn.stats.packets, 200_000);
  assert.equal(conn.stats.dropped, 0);
  assert.equal(conn.ring.length, 256, 'diagnostic ring is capped');
  assert.ok(conn.sentTimestamps.size <= 1_024, 'sent timestamp table is capped');
  assert.equal(conn.window.pending.size, 0, 'in-order stream leaves no pending extents');
  assert.ok(summary.retainedBytes < 200_000, `retained bytes ${summary.retainedBytes} must stay small`);
  // Same order of magnitude at 50k and 200k packets (no linear growth).
  assert.ok(Math.abs(summary.retainedBytes - retainedAt50k) < 50_000);
  assert.ok(conn.sentTimestamps.evictions > 0);
});

test('bounded ring discards oldest verdicts', () => {
  const conn = new PawsConnection(tuple, { maxRing: 10 });
  for (let i = 0; i < 100; i += 1) {
    conn.handlePacket({ tsval: i, seq: i * 10, len: 10 }, i);
  }
  assert.equal(conn.ring.length, 10);
  assert.equal(conn.ring[0].tsval, 90);
  assert.equal(conn.ring[9].tsval, 99);
});
