import test from 'node:test';
import assert from 'node:assert/strict';
import { PawsConnection, ConnectionState, AnomalyType, VerdictReason } from '../src/paws.js';
import { validateEvents } from '../src/validator.js';

const tuple = {
  srcIp: '203.0.113.5',
  srcPort: 443,
  dstIp: '192.0.2.20',
  dstPort: 51_000,
  protocol: 'tcp',
};

test('peer reboot resets TSval epoch: PAWS rollback is recovered, packet accepted', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 5_000_000, seq: 1000, len: 100 }, 0);
  conn.handlePacket({ tsval: 5_100_000, seq: 1100, len: 100 }, 100_000);
  conn.handleReboot({ reason: 'peer power cycle' }, 100_500);

  const afterReboot = conn.handlePacket(
    { tsval: 60, seq: 1200, len: 100, epoch: 1, expect: 'accept' },
    101_000,
  );
  assert.equal(afterReboot.accepted, true);
  assert.equal(afterReboot.reason, VerdictReason.REBASELINE);
  assert.equal(afterReboot.state, ConnectionState.RECOVERING);
  assert.ok(afterReboot.anomalies.some((a) => a.type === AnomalyType.TIME_JUMP && a.cause === 'reboot'));
  assert.ok(afterReboot.recovery.some((r) => r.action === 'REBASELINE_TS_RECENT'));
  assert.equal(conn.stats.rebaselines, 1);
  assert.equal(conn.tsRecent, 60);

  const next = conn.handlePacket({ tsval: 160, seq: 1300, len: 100, epoch: 1 }, 101_100);
  assert.equal(next.accepted, true);
  assert.equal(conn.state, ConnectionState.ESTABLISHED);
});

test('half-modulo trap: old-incarnation packet with seemingly fresh TSval is rejected by sequence gate', () => {
  // The exact failure mode from the long replay analysis: after the reboot
  // baseline is 102, an old-era segment carries tsval 9001, which serial
  // arithmetic treats as 8899 ticks NEWER. PAWS alone would accept it; the
  // sequence window (old coordinates) must stop it first.
  const conn = new PawsConnection(tuple, { jumpTriggerTicks: 1_000 });
  conn.handlePacket({ tsval: 5_000_000, seq: 1000, len: 100 }, 0);
  conn.handlePacket({ tsval: 5_100_000, seq: 1100, len: 100 }, 100_000);
  conn.handleReboot({}, 100_500);
  conn.handlePacket({ tsval: 60, seq: 1200, len: 100 }, 101_000);
  conn.handlePacket({ tsval: 102, seq: 1300, len: 100 }, 101_100);

  const trap = conn.handlePacket(
    { tsval: 9_001, seq: 1050, len: 100, stale: true, kind: 'old-epoch-trap' },
    101_200,
  );
  assert.equal(trap.accepted, false);
  assert.equal(trap.reason, VerdictReason.SEQ_OLD);
  assert.equal(trap.enteredWindow, false);
  assert.equal(conn.tsRecent, 102); // baseline not polluted
  assert.equal(conn.stats.rebaselines, 1); // only the legitimate reboot packet
});

test('half-modulo trap with epoch label is rejected at the epoch gate', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 5_000_000, seq: 1000, len: 100 }, 0);
  conn.handleReboot({}, 100);
  conn.handlePacket({ tsval: 60, seq: 1100, len: 100, epoch: 1 }, 110);

  const trap = conn.handlePacket(
    { tsval: 9_001, seq: 9_999, len: 100, epoch: 0, stale: true },
    120,
  );
  assert.equal(trap.accepted, false);
  assert.equal(trap.reason, VerdictReason.STALE_EPOCH);
  assert.equal(conn.stats.staleEpochDrops, 1);
});

test('reconnect with a new SYN/ISN re-anchors the window and old stream segments are rejected', () => {
  const conn = new PawsConnection(tuple);
  conn.handlePacket({ tsval: 900_000, seq: 10_000_000, len: 1000 }, 0);
  conn.handleReconnect({ reason: 'new TCP connection on same five-tuple' }, 5_000);

  const syn = conn.handlePacket({ syn: true, seq: 5_000, tsval: 10 }, 5_010);
  assert.equal(syn.accepted, true);
  assert.equal(syn.reason, VerdictReason.SYN_ANCHOR);
  assert.equal(conn.window.rcvNext, 5_001);
  assert.equal(conn.epoch, 2); // handleReconnect bumped to 1, SYN to 2

  const data = conn.handlePacket({ tsval: 20, seq: 5_001, len: 100 }, 5_020);
  assert.equal(data.accepted, true);

  // Old incarnation segment with a far-away sequence number.
  const oldFar = conn.handlePacket({ tsval: 899_000, seq: 10_000_000, len: 1000, stale: true }, 5_100);
  assert.equal(oldFar.accepted, false);
  assert.equal(oldFar.reason, VerdictReason.SEQ_FUTURE);

  // Old incarnation segment with a low sequence number below the new ISN.
  const oldLow = conn.handlePacket({ tsval: 898_000, seq: 999, len: 100, stale: true }, 5_110);
  assert.equal(oldLow.accepted, false);
  assert.equal(oldLow.reason, VerdictReason.SEQ_OLD);
});

test('full reconnect script scores zero erroneous decisions', () => {
  const events = [
    { type: 'connect', tuple, now: 0 },
    { type: 'packet', tuple, now: 0, tsval: 5_000_000, seq: 1000, len: 100 },
    { type: 'packet', tuple, now: 100_000, tsval: 5_100_000, seq: 1100, len: 100 },
    { type: 'reboot', tuple, now: 100_500 },
    { type: 'packet', tuple, now: 101_000, tsval: 60, seq: 1200, len: 100, expect: 'accept' },
    { type: 'packet', tuple, now: 101_300, tsval: 160, seq: 1300, len: 100, expect: 'accept' },
    { type: 'packet', tuple, now: 101_400, tsval: 9_001, seq: 1050, len: 100, stale: true, kind: 'old-epoch-trap' },
    { type: 'packet', tuple, now: 102_000, tsval: 15_000, seq: 1250, len: 50, expect: 'drop' },
  ];
  const report = validateEvents(events);
  assert.equal(report.score.erroneousDrops, 0, JSON.stringify(report.score.mismatches));
  assert.equal(report.score.erroneousAccepts, 0);
  assert.equal(report.score.matched, 3);
  const trapResult = report.results.filter((r) => r.type === 'PACKET').at(-2);
  assert.equal(trapResult.accepted, false);
  assert.equal(trapResult.reason, VerdictReason.SEQ_OLD);
});
