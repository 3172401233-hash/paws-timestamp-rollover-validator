import test from 'node:test';
import assert from 'node:assert/strict';
import { ReceiveWindow, WindowClass, segmentLength } from '../src/window.js';

const TUPLE = { srcIp: '10.0.0.1', srcPort: 1, dstIp: '10.0.0.2', dstPort: 2, protocol: 'tcp' };

test('segmentLength counts payload plus SYN/FIN', () => {
  assert.equal(segmentLength({ len: 100 }), 100);
  assert.equal(segmentLength({ payload: 1460 }), 1460);
  assert.equal(segmentLength({ payload: Buffer.alloc(7) }), 7);
  assert.equal(segmentLength({ seq: 1, syn: true }), 1);
  assert.equal(segmentLength({ len: 10, fin: true }), 11);
});

test('window classifies old, in-window and future segments', () => {
  const win = new ReceiveWindow({ size: 65_535 });
  win.anchor(1000); // RCV.NXT = 1000 after SYN at ISN 999
  assert.equal(win.classify(900, 100), WindowClass.OLD); // ends at 1000
  assert.equal(win.classify(1000, 100), WindowClass.IN);
  assert.equal(win.classify(5000, 100), WindowClass.IN);
  assert.equal(win.classify(70_000, 100), WindowClass.FUTURE);
  assert.equal(win.classify(1000, 0), WindowClass.CONTROL);
});

test('admit advances RCV.NXT through in-order and reordered extents', () => {
  const win = new ReceiveWindow({ size: 65_535 });
  win.anchor(1);

  // Segment 2 arrives first (out of order).
  const future = win.admit(101, 100);
  assert.equal(future.wasNext, false);
  assert.equal(future.advanced, false);
  assert.equal(win.rcvNext, 1);
  assert.equal(win.pending.size, 1);

  // Segment 1 fills the gap; both extents merge.
  const gap = win.admit(1, 100);
  assert.equal(gap.wasNext, true);
  assert.equal(gap.advanced, true);
  assert.equal(gap.advancedBytes, 200);
  assert.equal(win.rcvNext, 201);
  assert.equal(win.pending.size, 0);

  // The old segment is now classified old.
  assert.equal(win.classify(1, 100), WindowClass.OLD);
});

test('window stays bounded when the pending map exceeds capacity', () => {
  const win = new ReceiveWindow({ size: 0x7fff_ffff, maxPending: 16 });
  win.anchor(0);
  for (let i = 1; i <= 40; i += 1) {
    win.admit(i * 1000, 100); // all out-of-order far ahead
  }
  assert.ok(win.pending.size <= 16);
  assert.ok(win.pendingEvictions > 0);
  assert.ok(win.approxRetainedBytes() < 10_000);
});

test('sequence wrap classification stays serial-correct', () => {
  const win = new ReceiveWindow({ size: 65_535 });
  win.anchor(0xffff_fff0);
  assert.equal(win.classify(0xffff_fff0, 10), WindowClass.IN);
  assert.equal(win.classify(0x0000_0000, 100), WindowClass.IN); // wraps into window
  assert.equal(win.classify(0xffff_f000, 100), WindowClass.OLD);
});
