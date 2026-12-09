// TCP sequence-number receive window with wrap-aware classification and a
// bounded out-of-order extent tracker.
//
// The window is the structural fence against expired segments: a segment
// whose sequence range is already below RCV.NXT (a late/duplicate segment
// from an older incarnation) or entirely beyond RCV.NXT+RCV.WND is never
// admitted, regardless of how its timestamp compares in serial space.

import { toUint32, serialDiff } from './serial.js';

export const WindowClass = Object.freeze({
  OLD: 'old', // fully below RCV.NXT: late / duplicate / old incarnation
  IN: 'in-window', // overlaps [RCV.NXT, RCV.NXT+RCV.WND)
  FUTURE: 'future', // starts at/beyond the right edge of the window
  CONTROL: 'control', // zero-length ACK / control segment
});

// Number of sequence bytes a segment consumes: payload length plus SYN/FIN.
// `payload` may be a numeric byte count (the offline model convention) or a
// value with a `.length` (strings/buffers in richer event scripts).
export function segmentLength(pkt = {}) {
  const raw = pkt.len ?? pkt.payload ?? 0;
  const payloadBytes = typeof raw === 'number' ? raw : raw?.length ?? 0;
  return payloadBytes + (pkt.syn === true ? 1 : 0) + (pkt.fin === true ? 1 : 0);
}

export function segmentEnd(seq, segLen) {
  return toUint32(toUint32(seq) + segLen);
}

export class ReceiveWindow {
  constructor({ size = 65_535, maxPending = 1_024 } = {}) {
    if (!Number.isInteger(size) || size < 1 || size > 0x7fff_ffff) {
      throw new RangeError('window size must be an integer in [1, 2^31-1]');
    }
    this.size = size;
    this.maxPending = maxPending;
    // RCV.NXT as uint32; null until the first segment or an explicit SYN anchor.
    this.rcvNext = null;
    // Out-of-order received extents: startSeq(uint32) -> endSeq(uint32).
    this.pending = new Map();
    this.pendingEvictions = 0;
    this.contiguousBytes = 0;
  }

  // Anchor the window at an ISN (a SYN consumes its sequence number).
  anchor(isn) {
    this.rcvNext = toUint32(isn);
    this.pending.clear();
  }

  reset() {
    this.rcvNext = null;
    this.pending.clear();
    this.contiguousBytes = 0;
  }

  classify(seq, segLen) {
    const start = toUint32(seq);
    if (segLen === 0) {
      return WindowClass.CONTROL;
    }
    if (this.rcvNext === null) {
      return WindowClass.IN;
    }
    const end = segmentEnd(start, segLen);
    // Whole segment sits at or before RCV.NXT in serial space.
    if (serialDiff(end, this.rcvNext) <= 0) {
      return WindowClass.OLD;
    }
    const rightEdge = toUint32(this.rcvNext + this.size);
    if (serialDiff(start, rightEdge) >= 0) {
      return WindowClass.FUTURE;
    }
    return WindowClass.IN;
  }

  // Record an admitted segment and advance RCV.NXT through contiguous extents.
  // Returns whether the arriving segment was the exact next expected one and
  // how many contiguous bytes were newly delivered.
  admit(seq, segLen) {
    const start = toUint32(seq);
    const end = segmentEnd(start, segLen);
    const wasUnanchored = this.rcvNext === null;
    const wasNext = wasUnanchored || start === this.rcvNext;
    if (wasUnanchored) {
      this.rcvNext = start;
    }
    if (segLen > 0 && !this.pending.has(start)) {
      this.pending.set(start, end);
    }

    let advancedBytes = 0;
    let guard = 0;
    while (this.rcvNext !== null && this.pending.has(this.rcvNext) && guard <= this.maxPending + 1) {
      const nextEnd = this.pending.get(this.rcvNext);
      this.pending.delete(this.rcvNext);
      advancedBytes += (nextEnd - this.rcvNext) >>> 0;
      this.rcvNext = nextEnd;
      guard += 1;
    }
    this.contiguousBytes += advancedBytes;

    if (this.pending.size > this.maxPending) {
      const oldestKey = this.pending.keys().next().value;
      this.pending.delete(oldestKey);
      this.pendingEvictions += 1;
    }
    return { advanced: advancedBytes > 0, wasNext, advancedBytes };
  }

  approxRetainedBytes() {
    return this.pending.size * 96;
  }
}
