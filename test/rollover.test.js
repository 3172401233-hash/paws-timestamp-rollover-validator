import test from 'node:test';
import assert from 'node:assert/strict';
import { PawsConnection, AnomalyType } from '../src/paws.js';

const tuple = {
  srcIp: '198.51.100.1',
  srcPort: 443,
  dstIp: '192.0.2.10',
  dstPort: 40_000,
  protocol: 'tcp',
};

test('TSval rollover past 2^32 keeps PAWS accepting packets', () => {
  const conn = new PawsConnection(tuple);
  const first = conn.handlePacket({ tsval: 0xffff_fff0, tsecr: 0, seq: 1000, len: 100 }, 0);
  assert.equal(first.accepted, true);

  const wrapped = conn.handlePacket({ tsval: 0x0000_0005, tsecr: 0, seq: 1100, len: 100 }, 21);
  assert.equal(wrapped.accepted, true);
  assert.ok(wrapped.anomalies.some((a) => a.type === AnomalyType.ROLLOVER));
  assert.equal(conn.stats.dropped, 0);
  assert.equal(conn.stats.rollovers, 1);
  assert.equal(conn.tsRecent, 0x0000_0005);
});

test('pre-rollover straggler arriving after rollover is dropped', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 0xffff_fff0, seq: 1000, len: 100 }, 0);
  conn.handlePacket({ tsval: 0x0000_0005, seq: 1100, len: 100 }, 21);

  const late = conn.handlePacket(
    { tsval: 0xffff_fffe, seq: 1050, len: 50, expect: 'drop', stale: true },
    30,
  );
  assert.equal(late.accepted, false);
  assert.ok([late.reason].includes('PAWS_TSVAL_OLDER_THAN_TS_RECENT') || late.reason === 'SEQ_BELOW_RCV_NEXT');
  assert.ok(late.anomalies.some((a) => a.type === AnomalyType.LATE_PACKET || a.type === AnomalyType.OLD_SEGMENT));
  assert.equal(late.recovery.length, 0);
  assert.equal(conn.stats.rebaselines, 0);
  assert.equal(conn.tsRecent, 0x0000_0005);
});

test('RTTM measures RTT across our own timestamp rollover', () => {
  const conn = new PawsConnection(tuple, { ourTsOffset: 0xffff_fff0 });
  const sentTsval = conn.markSent(20);
  assert.equal(sentTsval, 4); // 20 + 0xfffffff0 wraps past 2^32

  const res = conn.handlePacket({ tsval: 5000, tsecr: sentTsval, seq: 1, len: 0, rtt: 32 }, 52);
  assert.equal(res.accepted, true);
  assert.equal(res.rtt.sample, 32);
  assert.equal(res.anomalies.filter((a) => a.type === AnomalyType.RTT_MISMATCH).length, 0);
});

test('rollover scenario scores correctly through validateEvents', async () => {
  const { validateEvents } = await import('../src/validator.js');
  const events = [
    { type: 'connect', tuple, now: 0 },
    { type: 'packet', tuple, now: 0, tsval: 0xffff_fff0, seq: 1, len: 100 },
    { type: 'packet', tuple, now: 21, tsval: 5, seq: 101, len: 100 },
    { type: 'packet', tuple, now: 30, tsval: 0xffff_fffe, seq: 1050, len: 50, expect: 'drop' },
  ];
  const report = validateEvents(events);
  assert.equal(report.score.total, 1);
  assert.equal(report.score.erroneousDrops, 0);
  assert.equal(report.score.erroneousAccepts, 0);
});
