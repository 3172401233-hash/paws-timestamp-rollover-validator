// Per-connection PAWS (RFC 7323) state machine for offline event streams.
//
// Decision pipeline for every packet:
//   1. incarnation/epoch gate  - packets from a superseded reboot/NAT epoch
//                                (when the trace labels them) are rejected;
//   2. sequence receive-window - old/duplicate and far-future segments are
//                                rejected before any timestamp reasoning;
//   3. wrap-aware PAWS serial   - normal monotonic TSval passes; a small
//                                backward move is a genuinely late segment;
//   4. bounded re-baseline      - a large backward jump (device reboot clock
//                                reset, NAT offset shift) on a window-valid
//                                segment re-baselines TS.Recent and accepts
//                                the segment, so recovery costs ~0 drops.
//
// The structural safety property: recovery can only re-baseline from a packet
// that already passed the epoch and sequence-window gates. An expired segment
// from an old incarnation carries old coordinates and is stopped at gates
// 1/2, so it can never enter the receive window or pollute TS.Recent.

import {
  toUint32,
  serialDiff,
  serialGt,
  serialGeq,
  isRolloverTransition,
} from './serial.js';
import { ReceiveWindow, segmentLength, WindowClass } from './window.js';
import { RttEstimator } from './rttm.js';
import { BoundedMap } from './bounded.js';

export const ConnectionState = Object.freeze({
  ESTABLISHED: 'ESTABLISHED',
  RECOVERING: 'RECOVERING',
});

export const Decision = Object.freeze({
  ACCEPT: 'accept',
  DROP: 'drop',
});

// Stable machine-readable verdict reasons.
export const VerdictReason = Object.freeze({
  ACCEPT: 'ACCEPT',
  SYN_ANCHOR: 'SYN_ANCHOR',
  STALE_EPOCH: 'STALE_EPOCH',
  SEQ_OLD: 'SEQ_BELOW_RCV_NEXT',
  SEQ_FUTURE: 'SEQ_BEYOND_WINDOW',
  PAWS_OLD: 'PAWS_TSVAL_OLDER_THAN_TS_RECENT',
  REBASELINE: 'PAWS_BACKWARD_JUMP_REBASELINED',
});

export const AnomalyType = Object.freeze({
  LATE_PACKET: 'LATE_PACKET',
  STALE_EPOCH: 'STALE_EPOCH',
  OLD_SEGMENT: 'OLD_SEGMENT',
  FUTURE_SEGMENT: 'FUTURE_SEGMENT',
  TIME_JUMP: 'TIME_JUMP',
  ROLLOVER: 'ROLLOVER',
  NAT_OFFSET_SHIFT: 'NAT_OFFSET_SHIFT',
  REBOOT_EPOCH: 'REBOOT_EPOCH',
  RTT_MISMATCH: 'RTT_MISMATCH',
  SEQUENCE_DISCONTINUITY: 'SEQUENCE_DISCONTINUITY',
});

export const RecoveryAction = Object.freeze({
  REBASELINE_TS_RECENT: 'REBASELINE_TS_RECENT',
  RESET_WINDOW: 'RESET_WINDOW',
});

export function tupleKey(tuple) {
  const protocol = tuple?.protocol ?? 'tcp';
  return `${tuple?.srcIp}:${tuple?.srcPort}>${tuple?.dstIp}:${tuple?.dstPort}/${protocol}`;
}

function normalizeTuple(tuple) {
  for (const field of ['srcIp', 'srcPort', 'dstIp', 'dstPort']) {
    if (tuple?.[field] === undefined || tuple?.[field] === null) {
      throw new TypeError(`five-tuple is missing ${field}`);
    }
  }
  return { protocol: 'tcp', ...tuple };
}

const DEFAULT_OPTIONS = Object.freeze({
  paws: true,
  useEpoch: true,
  windowSize: 65_535,
  maxPending: 1_024,
  // A backward serial move of at least this many TS ticks without an announced
  // reboot/NAT event is treated as an inferred clock/offset reset rather
  // than ordinary reordering/lateness. 10 s at a 1 ms TS tick; normal
  // reorder jitter in the replay stays far below it.
  jumpTriggerTicks: 10_000,
  rttToleranceMs: 5,
  ourTsOffset: 0,
  maxRing: 256,
  maxSentTimestamps: 1_024,
  initialRcvNext: null,
});

export class PawsConnection {
  constructor(tuple, options = {}) {
    this.tuple = normalizeTuple(tuple);
    this.key = tupleKey(this.tuple);
    this.options = { ...DEFAULT_OPTIONS, ...options };
    this.state = ConnectionState.ESTABLISHED;

    // PAWS baseline (TS.Recent) in the current wire-timestamp regime.
    this.tsRecent = null;
    this.lastWireTsval = null;
    this.lastRollover = null;

    // Incarnation / observation regime.
    this.epoch = 0;
    this.natOffset = 0;
    this.natOffsetSigned = 0;
    this.pendingJump = null;

    this.window = new ReceiveWindow({
      size: this.options.windowSize,
      maxPending: this.options.maxPending,
    });
    if (this.options.initialRcvNext !== null && this.options.initialRcvNext !== undefined) {
      this.window.anchor(this.options.initialRcvNext);
    }

    this.rttm = new RttEstimator(options.rttm ?? {});
    // Our own sent TSval -> send time, bounded so one-way flows cannot grow it.
    this.sentTimestamps = new BoundedMap(this.options.maxSentTimestamps);

    // Counters only: no per-packet log. The bounded ring keeps the most
    // recent verdicts available for diagnostics without growing with age.
    this.stats = {
      packets: 0,
      accepted: 0,
      dropped: 0,
      rebaselines: 0,
      recoveries: 0,
      rollovers: 0,
      reboots: 0,
      natShifts: 0,
      staleEpochDrops: 0,
      oldSegmentDrops: 0,
      futureSegmentDrops: 0,
      pawsOldDrops: 0,
      byReason: {},
    };
    this.ring = [];
  }

  // ---- lifecycle events -------------------------------------------------

  handleReboot(event = {}, now = null) {
    const at = now ?? event.now ?? 0;
    if (event.epoch !== undefined && event.epoch !== null) {
      this.epoch = Math.max(this.epoch, Number(event.epoch) >>> 0);
    } else {
      this.epoch += 1;
    }
    this.pendingJump = {
      kind: 'reboot',
      at,
      reason: event.reason ?? 'peer restart',
    };
    this.stats.reboots += 1;
    return { key: this.key, type: 'REBOOT_EVENT', epoch: this.epoch, at };
  }

  handleNat(event = {}, now = null) {
    const at = now ?? event.now ?? 0;
    const previousSigned = this.natOffsetSigned;
    this.natOffsetSigned = Number(event.offset ?? 0);
    this.natOffset = toUint32(this.natOffsetSigned);
    this.pendingJump = {
      kind: 'nat',
      at,
      offset: this.natOffsetSigned,
      delta: this.natOffsetSigned - previousSigned,
    };
    this.stats.natShifts += 1;
    return {
      key: this.key,
      type: 'NAT_EVENT',
      offset: this.natOffsetSigned,
      delta: this.natOffsetSigned - previousSigned,
      at,
    };
  }

  // Explicit new connection incarnation on the same five-tuple (reconnect).
  // Sequence and timestamp baselines start over.
  handleReconnect(event = {}, now = null) {
    const at = now ?? event.now ?? 0;
    this.epoch += 1;
    this.window.reset();
    this.tsRecent = null;
    this.lastWireTsval = null;
    this.pendingJump = { kind: 'reconnect', at, reason: event.reason ?? 'reconnect' };
    this.state = ConnectionState.ESTABLISHED;
    this.stats.reboots += 1;
    return { key: this.key, type: 'RECONNECT_EVENT', epoch: this.epoch, at };
  }

  // A SYN (new ISN) anchors the receive window and declares an incarnation.
  handleSyn(event = {}, now = null) {
    const at = now ?? event.now ?? 0;
    const isn = event.seq ?? event.isn ?? 0;
    if (event.epoch !== undefined && event.epoch !== null) {
      this.epoch = Math.max(this.epoch, Number(event.epoch) >>> 0);
    } else {
      this.epoch += 1;
    }
    this.window.anchor(toUint32(isn + 1)); // SYN consumes one sequence number
    this.tsRecent = null;
    this.pendingJump = null;
    return { key: this.key, type: 'SYN_EVENT', epoch: this.epoch, isn: toUint32(isn), at };
  }

  // Record a timestamp we put on the wire; a later TSecr echo yields RTT.
  markSent(now) {
    const tsval = toUint32(Number(now) + this.options.ourTsOffset);
    this.sentTimestamps.set(tsval, Number(now));
    return tsval;
  }

  // ---- per-packet decision ---------------------------------------------

  handlePacket(pkt, nowArg = null) {
    if (!pkt || typeof pkt !== 'object') {
      throw new TypeError('handlePacket expects a packet event object');
    }
    const now = Number(nowArg ?? pkt.now ?? 0);
    const anomalies = [];
    const recovery = [];
    const tsval = toUint32(pkt.tsval ?? 0);
    const tsecr = toUint32(pkt.tsecr ?? 0);
    const hasSeq = pkt.seq !== undefined && pkt.seq !== null;
    const seq = hasSeq ? toUint32(pkt.seq) : null;
    const segLen = segmentLength(pkt);
    const id = pkt.id ?? null;

    this.stats.packets += 1;
    const rtt = this.measureRtt(tsecr, pkt, now, anomalies);

    const verdict = {
      type: 'PACKET',
      key: this.key,
      id,
      now,
      seq,
      tsval,
      tsecr,
      epoch: this.epoch,
      accepted: false,
      enteredWindow: false,
      decision: Decision.DROP,
      reason: VerdictReason.ACCEPT,
      windowClass: WindowClass.CONTROL,
      pawsPass: true,
      state: this.state,
      anomalies,
      recovery,
      rtt,
      tsRecent: this.tsRecent,
    };

    const finishDrop = (reason, extra = {}) => {
      verdict.accepted = false;
      verdict.enteredWindow = false;
      verdict.decision = Decision.DROP;
      verdict.reason = reason;
      verdict.state = this.state;
      Object.assign(verdict, extra);
      this.stats.dropped += 1;
      this.bumpReason(reason);
      this.ringPush(verdict);
      return verdict;
    };

    // Sequence-window class is computed first for reporting and for the
    // recovery invariant; the epoch gate below still has decision priority.
    let windowClass = WindowClass.CONTROL;
    if (seq !== null) {
      windowClass = this.window.classify(seq, segLen);
    }
    verdict.windowClass = windowClass;

    // Gate 1: incarnation epoch (only when the trace carries labels).
    if (this.options.useEpoch && pkt.epoch !== undefined && pkt.epoch !== null) {
      const packetEpoch = Number(pkt.epoch) >>> 0;
      if (packetEpoch > this.epoch) {
        // A packet announces an epoch boundary the event stream did not carry.
        this.epoch = packetEpoch;
      } else if (packetEpoch < this.epoch) {
        this.stats.staleEpochDrops += 1;
        anomalies.push({
          type: AnomalyType.STALE_EPOCH,
          packetEpoch,
          currentEpoch: this.epoch,
          tsval,
        });
        return finishDrop(VerdictReason.STALE_EPOCH, { pawsPass: false });
      }
      verdict.epoch = this.epoch;
    }

    // A standalone SYN packet re-anchors the window (reconnect with new ISN).
    if (pkt.syn === true && seq !== null) {
      if (pkt.epoch !== undefined && pkt.epoch !== null) {
        this.epoch = Math.max(this.epoch, Number(pkt.epoch) >>> 0);
      } else {
        this.epoch += 1;
      }
      this.window.anchor(toUint32(seq + 1));
      this.tsRecent = tsval;
      this.pendingJump = null;
      this.stats.accepted += 1;
      this.bumpReason(VerdictReason.SYN_ANCHOR);
      verdict.accepted = true;
      verdict.enteredWindow = true;
      verdict.decision = Decision.ACCEPT;
      verdict.reason = VerdictReason.SYN_ANCHOR;
      verdict.windowClass = WindowClass.IN;
      verdict.state = ConnectionState.ESTABLISHED;
      this.state = ConnectionState.ESTABLISHED;
      this.ringPush(verdict);
      return verdict;
    }

    // Gate 2: sequence receive window, before any timestamp recovery.
    if (windowClass === WindowClass.OLD) {
      this.stats.oldSegmentDrops += 1;
      anomalies.push({
        type: AnomalyType.OLD_SEGMENT,
        seq,
        segLen,
        rcvNext: this.window.rcvNext,
        tsval,
        tsRecent: this.tsRecent,
      });
      if (pkt.expect === 'drop' || pkt.stale === true || pkt.expired === true) {
        anomalies.push({ type: AnomalyType.LATE_PACKET, tsval, tsRecent: this.tsRecent });
      }
      return finishDrop(VerdictReason.SEQ_OLD, { pawsPass: this.tsRecent === null || serialGeq(tsval, this.tsRecent) });
    }

    if (windowClass === WindowClass.FUTURE) {
      this.stats.futureSegmentDrops += 1;
      anomalies.push({
        type: AnomalyType.FUTURE_SEGMENT,
        seq,
        segLen,
        rcvNext: this.window.rcvNext,
        windowSize: this.window.size,
      });
      return finishDrop(VerdictReason.SEQ_FUTURE, { pawsPass: true });
    }

    // Gate 3: wrap-aware PAWS against TS.Recent (the contiguous front).
    let rebaseline = null;
    if (this.options.paws && this.tsRecent !== null) {
      const cmp = serialDiff(tsval, this.tsRecent);
      if (cmp < 0) {
        verdict.pawsPass = false;
        const backTicks = -cmp;
        const announced =
          this.pendingJump !== null &&
          (this.pendingJump.kind === 'reboot' ||
            this.pendingJump.kind === 'nat' ||
            this.pendingJump.kind === 'reconnect');
        const largeJump = backTicks >= this.options.jumpTriggerTicks;

        if (announced || largeJump) {
          const cause = this.pendingJump?.kind ?? 'INFERRED_JUMP';
          rebaseline = {
            from: this.tsRecent,
            to: tsval,
            backTicks,
            cause,
          };
          this.tsRecent = tsval;
          this.stats.rebaselines += 1;
          this.stats.recoveries += 1;
          this.state = ConnectionState.RECOVERING;
          recovery.push({ action: RecoveryAction.REBASELINE_TS_RECENT, ...rebaseline });
          anomalies.push({
            type: AnomalyType.TIME_JUMP,
            direction: 'backward',
            cause,
            from: rebaseline.from,
            to: tsval,
            backTicks,
            announced: Boolean(announced),
          });
          this.pendingJump = null;
        } else {
          // Small backward move with no reset regime: a genuinely late /
          // reordered-against-front segment. PAWS drops it and the baseline
          // is untouched.
          this.stats.pawsOldDrops += 1;
          anomalies.push({
            type: AnomalyType.LATE_PACKET,
            tsval,
            tsRecent: this.tsRecent,
            backTicks,
          });
          return finishDrop(VerdictReason.PAWS_OLD, { pawsPass: false });
        }
      }
    } else if (this.tsRecent === null) {
      this.tsRecent = tsval;
    }

    // Rollover annotation (serial comparison already accepted the wrap).
    if (this.lastWireTsval !== null && isRolloverTransition(this.lastWireTsval, tsval)) {
      this.stats.rollovers += 1;
      this.lastRollover = { from: this.lastWireTsval, to: tsval, at: now };
      anomalies.push({
        type: AnomalyType.ROLLOVER,
        from: this.lastWireTsval,
        to: tsval,
        note: '32-bit TSval wrapped past 2^32',
      });
    }
    this.lastWireTsval = tsval;

    // Annotate a announced forward NAT regime shift on its first packet.
    if (this.pendingJump?.kind === 'nat' && rebaseline === null) {
      anomalies.push({
        type: AnomalyType.NAT_OFFSET_SHIFT,
        deltaTicks: this.pendingJump.delta,
        mode: 'forward-or-observed',
      });
      this.pendingJump = null;
    } else if (this.pendingJump?.kind === 'reboot' && rebaseline === null) {
      anomalies.push({
        type: AnomalyType.TIME_JUMP,
        direction: 'forward',
        cause: 'REBOOT',
        from: this.tsRecent,
        to: tsval,
      });
      this.pendingJump = null;
    }

    // Gate 4 bookkeeping: admit to the sequence window and advance the
    // PAWS baseline only from the contiguous front (mirrors
    // tcp_replace_ts_recent semantics: out-of-order future segments are
    // buffered but do not pull TS.Recent forward).
    let windowInfo = { advanced: false, wasNext: true };
    if (seq !== null && segLen > 0) {
      windowInfo = this.window.admit(seq, segLen);
    }
    if (rebaseline === null) {
      if (segLen === 0) {
        if (serialGt(tsval, this.tsRecent)) {
          this.tsRecent = tsval;
        }
      } else if (windowInfo.wasNext) {
        this.tsRecent = tsval;
      }
    }

    // Sequence discontinuity during recovery (new incarnation with new ISN
    // but no SYN anchor): report, never block the recovered flow.
    if (this.state === ConnectionState.RECOVERING && seq !== null && windowInfo.wasNext === false) {
      anomalies.push({
        type: AnomalyType.SEQUENCE_DISCONTINUITY,
        seq,
        rcvNext: this.window.rcvNext,
      });
    }

    if (this.state === ConnectionState.RECOVERING && rebaseline === null) {
      this.state = ConnectionState.ESTABLISHED;
    }

    this.stats.accepted += 1;
    const reason = rebaseline ? VerdictReason.REBASELINE : VerdictReason.ACCEPT;
    this.bumpReason(reason);
    verdict.accepted = true;
    verdict.enteredWindow = true;
    verdict.decision = Decision.ACCEPT;
    verdict.reason = reason;
    verdict.pawsPass = rebaseline === null;
    verdict.tsRecent = this.tsRecent;
    verdict.state = this.state;
    this.ringPush(verdict);
    return verdict;
  }

  measureRtt(tsecr, pkt, now, anomalies) {
    if (tsecr === 0 || !this.sentTimestamps.has(tsecr)) {
      return null;
    }
    const sentAt = this.sentTimestamps.get(tsecr);
    this.sentTimestamps.delete(tsecr);
    const sample = Math.max(0, now - sentAt);
    const rtt = this.rttm.sample(sample);
    if (pkt.rtt !== undefined && pkt.rtt !== null && Math.abs(sample - Number(pkt.rtt)) > this.options.rttToleranceMs) {
      anomalies.push({
        type: AnomalyType.RTT_MISMATCH,
        measuredMs: sample,
        expectedMs: Number(pkt.rtt),
      });
    }
    return rtt;
  }

  bumpReason(reason) {
    this.stats.byReason[reason] = (this.stats.byReason[reason] ?? 0) + 1;
  }

  ringPush(verdict) {
    this.ring.push(verdict);
    if (this.ring.length > this.options.maxRing) {
      this.ring.splice(0, this.ring.length - this.options.maxRing);
    }
  }

  // Deterministic estimate of resident model state (excludes the caller's
  // event/result retention). Must stay flat as connection duration grows.
  approxRetainedBytes() {
    return (
      this.ring.length * 220 +
      this.window.approxRetainedBytes() +
      this.sentTimestamps.approxBytes(96) +
      512
    );
  }

  summary() {
    return {
      key: this.key,
      state: this.state,
      epoch: this.epoch,
      tsRecent: this.tsRecent,
      lastWireTsval: this.lastWireTsval,
      natOffset: this.natOffsetSigned,
      rcvNext: this.window.rcvNext,
      windowSize: this.window.size,
      pendingExtents: this.window.pending.size,
      sentTimestamps: this.sentTimestamps.size,
      ringSize: this.ring.length,
      retainedBytes: this.approxRetainedBytes(),
      stats: {
        ...this.stats,
        byReason: { ...this.stats.byReason },
      },
      rtt: this.rttm.summary(),
    };
  }
}
