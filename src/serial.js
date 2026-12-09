// RFC 1982 style serial arithmetic for 32-bit TCP timestamps and sequence
// numbers. Every comparison is well-defined while the two values differ by
// less than 2^31 ticks, which holds for all traces in this repository.

export const UINT32_MODULUS = 0x1_0000_0000;
export const SERIAL_HALF = 0x8000_0000;

// Coerce any finite numeric input to an unsigned 32-bit wire value.
export function toUint32(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) {
    throw new TypeError(`uint32 value must be finite, got ${String(value)}`);
  }
  return number >>> 0;
}

// Signed serial distance a - b in the range [-2^31, 2^31).
export function serialDiff(a, b) {
  return ((toUint32(a) - toUint32(b)) >>> 0) | 0;
}

export function serialLt(a, b) {
  return serialDiff(a, b) < 0;
}

export function serialLeq(a, b) {
  return serialDiff(a, b) <= 0;
}

export function serialGt(a, b) {
  return serialDiff(a, b) > 0;
}

export function serialGeq(a, b) {
  return serialDiff(a, b) >= 0;
}

// Unsigned number of ticks moving forward from `from` to `to` modulo 2^32.
export function forwardDistance(from, to) {
  return (toUint32(to) - toUint32(from)) >>> 0;
}

export function serialMin(a, b) {
  return serialLt(a, b) ? toUint32(a) : toUint32(b);
}

export function serialMax(a, b) {
  return serialGt(a, b) ? toUint32(a) : toUint32(b);
}

// True when `prev` sits near the top of the uint32 space and `next` near
// the bottom, i.e. a counter wrapped between two consecutive observations.
export function isRolloverTransition(prev, next, highWater = 0xf000_0000, lowWater = 0x1000_0000) {
  return (
    toUint32(prev) >= highWater &&
    toUint32(next) <= lowWater &&
    serialGt(next, prev)
  );
}
