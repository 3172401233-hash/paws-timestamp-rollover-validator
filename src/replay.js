// Deterministic offline replay scripts.
//
// `iterateLongReplay` streams a >24h connection timeline:
//   phase PRE     : 26 simulated hours of bulk traffic (TSval ticks = ms,
//                   1200 ticks per segment -> ~93.6M tick clock span);
//   reboot        : peer clock epoch resets near zero while the sequence
//                   space keeps advancing (PAWS rollback failure mode);
//   stragglers    : old-epoch segments generated before the reboot arrive
//                   after it (the zero-violation correctness trap);
//   phase RB      : recovered traffic on the reset clock;
//   nat           : new NAT path rewrites subsequent TSval by a large
//                   negative offset (extra backward shift);
//   pre-NAT stragglers, phase NAT : recovered traffic under the new offset.
//
// Injected duplicates / late segments / adjacent reorderings exercise the
// drop and false-drop paths. Every event carries ground-truth annotations
// (`stale`, `kind`, `epoch`, `throughputWindow`) used only by the scoring
// layer; the decision engine never reads `stale`/`expected`.

import { toUint32 } from './serial.js';

export const LONG_TUPLE = Object.freeze({
  srcIp: '203.0.113.5',
  srcPort: 443,
  dstIp: '192.0.2.20',
  dstPort: 51_000,
  protocol: 'tcp',
});

export const TS_STEP = 1_200; // TS ticks per bulk segment (~1.2 s at 1 ms tick)
export const SEG_BYTES = 1_000;
export const SEQ_BASE = 100_000;
export const RB_TS_BASE = 24; // rebooted peer clock starts near zero
export const NAT_OFFSET = -1_500_000; // ~25 min extra backward shift

export const REPLAY_PROFILES = Object.freeze({
  // Used by `node --test`: still spans 26 simulated hours on the timestamp
  // clock, but fewer post-fault segments.
  test: {
    seed: 69_611,
    prePackets: 78_000,
    postRebootPackets: 4_000,
    postNatPackets: 8_000,
    windowPackets: 3_000,
    settlePackets: 60,
    reorderProb: 0.006,
    duplicateProb: 0.005,
    lateProb: 0.004,
    rebootStragglers: 24,
    natStragglers: 16,
  },
  // Full acceptance / reported numbers.
  full: {
    seed: 69_611,
    prePackets: 78_000,
    postRebootPackets: 18_000,
    postNatPackets: 36_000,
    windowPackets: 3_000,
    settlePackets: 60,
    reorderProb: 0.006,
    duplicateProb: 0.005,
    lateProb: 0.004,
    rebootStragglers: 24,
    natStragglers: 16,
  },
});

export function mulberry32(seed) {
  let a = seed >>> 0;
  return function nextRandom() {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

export function resolveProfile(scaleOrConfig = 'full') {
  if (typeof scaleOrConfig === 'string') {
    const profile = REPLAY_PROFILES[scaleOrConfig];
    if (!profile) {
      throw new RangeError(`unknown replay scale ${String(scaleOrConfig)}; expected 'test' or 'full'`);
    }
    return { ...profile };
  }
  return { ...REPLAY_PROFILES.full, ...scaleOrConfig };
}

function epochForIndex(index, cfg) {
  if (index < cfg.prePackets) return 0;
  return 1; // reboot incarnation; NAT is a path/offset change, same epoch
}

function seqForIndex(index) {
  return toUint32(SEQ_BASE + index * SEG_BYTES);
}

// Wire TSval of the bulk segment at global logical index `index`, respecting
// the reboot clock reset and the NAT offset regime.
export function tsForBulkIndex(index, cfg) {
  const pre = cfg.prePackets;
  const rb = cfg.postRebootPackets;
  if (index < pre) {
    return toUint32(index * TS_STEP);
  }
  if (index < pre + rb) {
    return toUint32(RB_TS_BASE + (index - pre) * TS_STEP);
  }
  const natIndex = index - pre - rb;
  return toUint32(RB_TS_BASE + rb * TS_STEP + natIndex * TS_STEP + NAT_OFFSET);
}

function throughputWindowForIndex(index, cfg) {
  const windowMs = cfg.windowPackets * TS_STEP;
  if (index >= cfg.prePackets - cfg.windowPackets && index < cfg.prePackets) {
    return { throughputWindow: 'pre', windowMs };
  }
  if (
    index >= cfg.prePackets + cfg.settlePackets &&
    index < cfg.prePackets + cfg.settlePackets + cfg.windowPackets
  ) {
    return { throughputWindow: 'postReboot', windowMs };
  }
  const natStart = cfg.prePackets + cfg.postRebootPackets;
  if (
    index >= natStart + cfg.settlePackets &&
    index < natStart + cfg.settlePackets + cfg.windowPackets
  ) {
    return { throughputWindow: 'postNat', windowMs };
  }
  return {};
}

// Streaming event generator. Each call yields a fresh deterministic script.
export function* iterateLongReplay(scaleOrConfig = 'full') {
  const cfg = resolveProfile(scaleOrConfig);
  const random = mulberry32(cfg.seed);
  const tuple = LONG_TUPLE;
  let arrivalNow = 0;
  let eventId = 0;
  const nextId = (prefix) => `${prefix}-${String(++eventId).padStart(6, '0')}`;

  yield { type: 'connect', tuple, now: 0, options: { jumpTriggerTicks: 10_000 } };

  const buildBulkPacket = (index, { echoRtt = false } = {}) => {
    const now = arrivalNow;
    const packet = {
      id: nextId('bulk'),
      type: 'packet',
      tuple,
      now,
      seq: seqForIndex(index),
      len: SEG_BYTES,
      tsval: tsForBulkIndex(index, cfg),
      tsecr: 0,
      epoch: epochForIndex(index, cfg),
      stream: 'bulk',
      kind: 'data',
      stale: false,
      ...throughputWindowForIndex(index, cfg),
    };
    let sendEvent = null;
    if (echoRtt) {
      const echoedNow = now - 4 * TS_STEP;
      sendEvent = { type: 'send', tuple, now: echoedNow };
      packet.tsecr = toUint32(echoedNow);
      packet.rtt = 4 * TS_STEP;
    }
    arrivalNow += TS_STEP;
    return { packet, sendEvent };
  };

  const emitStaleReference = (refIndex, kind, prefix) => {
    const packet = {
      id: nextId(prefix),
      type: 'packet',
      tuple,
      now: arrivalNow,
      seq: seqForIndex(refIndex),
      len: SEG_BYTES,
      tsval: tsForBulkIndex(refIndex, cfg),
      tsecr: 0,
      epoch: epochForIndex(refIndex, cfg),
      stream: 'bulk',
      kind,
      stale: true,
      expired: true,
    };
    arrivalNow += 1;
    return packet;
  };

  function* emitPhase(startIndex, count) {
    let offset = 0;
    while (offset < count) {
      const index = startIndex + offset;
      const reorder = random() < cfg.reorderProb && offset + 1 < count;
      if (reorder) {
        // Adjacent segments swap arrival order: the later segment arrives
        // first (newer TSval, out-of-order seq), then the earlier one.
        const later = buildBulkPacket(index + 1, { echoRtt: (index + 1) % 40 === 7 });
        if (later.sendEvent) yield later.sendEvent;
        yield later.packet;
        const earlier = buildBulkPacket(index, { echoRtt: false });
        if (earlier.sendEvent) yield earlier.sendEvent;
        yield earlier.packet;
        offset += 2;
      } else {
        const current = buildBulkPacket(index, { echoRtt: index % 40 === 7 });
        if (current.sendEvent) yield current.sendEvent;
        yield current.packet;
        offset += 1;
      }

      if (random() < cfg.duplicateProb && index > 200) {
        const lag = 2 + Math.floor(random() * 158);
        yield emitStaleReference(index - lag, 'duplicate', 'dup');
      }
      if (random() < cfg.lateProb && index > 8_000) {
        const lag = 300 + Math.floor(random() * 7_700);
        yield emitStaleReference(index - lag, 'late', 'late');
      }
    }
  };

  // Phase PRE: >24h of traffic before the fault.
  yield* emitPhase(0, cfg.prePackets);

  // Device reboot: peer timestamp epoch resets.
  yield {
    type: 'reboot',
    tuple,
    now: arrivalNow,
    reason: 'device power cycle after >24h uptime',
  };
  arrivalNow += 1;

  // Old-epoch stragglers from the pre-reboot incarnation arrive after reboot.
  for (let k = 0; k < cfg.rebootStragglers; k += 1) {
    const ref = cfg.prePackets - 1 - ((k * 37) % Math.max(1, cfg.prePackets - 200));
    yield emitStaleReference(ref, 'late-old-epoch', 'rb-straggler');
  }

  // Phase RB: recovered traffic on the reset clock.
  yield* emitPhase(cfg.prePackets, cfg.postRebootPackets);

  // New NAT path with an extra negative timestamp offset.
  yield {
    type: 'nat',
    tuple,
    now: arrivalNow,
    offset: NAT_OFFSET,
    reason: 'NAT path change with timestamp rewrite',
  };
  arrivalNow += 1;

  // Segments from the pre-NAT regime arrive late over the new path.
  for (let k = 0; k < cfg.natStragglers; k += 1) {
    const rbCount = cfg.postRebootPackets;
    const ref = cfg.prePackets + rbCount - 1 - ((k * 13) % Math.max(1, rbCount - 100));
    yield emitStaleReference(ref, 'late-pre-nat', 'nat-straggler');
  }

  // Phase NAT: steady traffic under the shifted offset.
  yield* emitPhase(cfg.prePackets + cfg.postRebootPackets, cfg.postNatPackets);
}

// Materialize a script into an array (tests / CLI inspection). The streaming
// runner used by the acceptance gates never materializes the whole script.
export function buildLongReplay(scaleOrConfig = 'full') {
  return [...iterateLongReplay(scaleOrConfig)];
}

// Small hand-written narrative covering every required scenario in a few
// dozen events: reboot rollback, backward NAT shift, genuine late drop,
// old-epoch trap with a seemingly fresh timestamp, and 32-bit rollover.
export function buildDemoEvents() {
  const main = {
    srcIp: '203.0.113.5',
    srcPort: 443,
    dstIp: '192.0.2.20',
    dstPort: 51_000,
    protocol: 'tcp',
  };
  const rollover = { ...main, dstPort: 52_000 };

  return [
    { type: 'connect', tuple: main, now: 0 },
    { type: 'send', tuple: main, now: 0 },
    { type: 'packet', tuple: main, now: 50, tsval: 5_000_050, tsecr: 0, seq: 1000, len: 100, rtt: 50 },
    { type: 'send', tuple: main, now: 100 },
    { type: 'packet', tuple: main, now: 150, tsval: 5_000_150, tsecr: 100, seq: 1100, len: 100, rtt: 50 },

    { type: 'reboot', tuple: main, now: 200, reason: 'device power cycle' },
    { type: 'packet', tuple: main, now: 250, tsval: 50, tsecr: 0, seq: 1200, len: 100, epoch: 1, expect: 'accept' },
    { type: 'packet', tuple: main, now: 300, tsval: 100, tsecr: 0, seq: 1300, len: 100, epoch: 1 },

    // Old-incarnation straggler: its timestamp (9001) looks serially NEWER
    // than the new baseline (102), so PAWS alone is fooled; epoch + sequence
    // gates reject it.
    { type: 'packet', tuple: main, now: 320, tsval: 9_001, tsecr: 0, seq: 500, len: 100, epoch: 0, stale: true, kind: 'old-epoch-trap' },
    { type: 'packet', tuple: main, now: 330, tsval: 102, tsecr: 0, seq: 1400, len: 100, epoch: 1 },

    { type: 'nat', tuple: main, now: 400, offset: -80 },
    { type: 'packet', tuple: main, now: 450, tsval: 170, tsecr: 0, seq: 1500, len: 100, epoch: 1, expect: 'accept' },

    // Genuinely old segment: sequence already below RCV.NXT.
    { type: 'packet', tuple: main, now: 500, tsval: 90, tsecr: 0, seq: 1250, len: 50, epoch: 1, expect: 'drop' },

    // Rollover connection.
    { type: 'connect', tuple: rollover, now: 0 },
    { type: 'packet', tuple: rollover, now: 0, tsval: 0xffff_fff0, tsecr: 0, seq: 1, len: 100 },
    { type: 'packet', tuple: rollover, now: 21, tsval: 0x0000_0005, tsecr: 0, seq: 101, len: 100 },
    // Pre-rollover straggler arrives after the wrap: small backward serial
    // move against the new baseline and an old position in the window.
    { type: 'packet', tuple: rollover, now: 30, tsval: 0xffff_fffe, tsecr: 0, seq: 1050, len: 50, expect: 'drop' },
  ];
}
