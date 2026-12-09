import test from 'node:test';
import assert from 'node:assert/strict';
import {
  toUint32,
  serialDiff,
  serialLt,
  serialGt,
  serialGeq,
  forwardDistance,
  isRolloverTransition,
  UINT32_MODULUS,
} from '../src/serial.js';

test('uint32 coercion wraps negatives and floats', () => {
  assert.equal(toUint32(0x1_0000_0005), 5);
  assert.equal(toUint32(-1), 0xffff_ffff);
  assert.equal(toUint32(1.9), 1);
  assert.throws(() => toUint32(NaN), TypeError);
});

test('serial comparisons stay correct across the 2^32 wrap', () => {
  const before = 0xffff_fff0;
  const after = 0x0000_0005;
  assert.equal(serialDiff(after, before), 21); // 0xfffffff0 + 21 wraps to 5
  assert.equal(serialGt(after, before), true);
  // Across the wrap, the near-max counter is serially OLDER than the small one.
  assert.equal(serialLt(before, after), true);
  assert.equal(serialLt(after, before), false);
  assert.equal(serialGeq(after, before), true);
  assert.equal(serialLt(0x0000_0001, 0x0000_0002), true);
  assert.equal(serialDiff(0, 1), -1);
});

test('forwardDistance measures modulo ticks', () => {
  assert.equal(forwardDistance(0xffff_fff0, 5), 21);
  assert.equal(forwardDistance(100, 200), 100);
  assert.equal(forwardDistance(200, 100), UINT32_MODULUS - 100);
});

test('isRolloverTransition detects high-to-low wraps', () => {
  assert.equal(isRolloverTransition(0xffff_fff0, 5), true);
  assert.equal(isRolloverTransition(5_000_000, 5_000_100), false);
  assert.equal(isRolloverTransition(0xffff_ffff, 0), true);
  // A backward reboot jump from a mid counter is not a wrap transition.
  assert.equal(isRolloverTransition(90_000_000, 24), false);
});
