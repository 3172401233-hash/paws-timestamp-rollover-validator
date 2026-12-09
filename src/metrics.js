// Online metrics for long-replay acceptance. The accumulator keeps counters
// only (plus fixed-size throughput windows), so measuring a million packets
// does not retain per-packet objects in the model layer.

import { segmentLength } from './window.js';

export const GATE_LIMITS = Object.freeze({
  correctnessViolations: 0, // stale/expired packets accepted into the window
  maxFalseDropRate: 0.001, // normal traffic false-drop ceiling: 0.1%
  minThroughputRatio: 0.85, // recovered goodput / pre-failure goodput
  maxRetainedBytes: 1_000_000, // model resident-state bound (1 MiB)
  maxHeapGrowthMb: 64, // post-warmup live-heap growth bound
});

export class MetricsAccumulator {
  constructor() {
    this.reset();
  }

  reset() {
    this.packets = 0;
    this.accepted = 0;
    this.dropped = 0;
    this.staleTotal = 0;
    this.staleAccepted = 0;
    this.staleEnteredWindow = 0;
    this.validTotal = 0;
    this.validDropped = 0;
    this.bulkBytesAccepted = 0;
    this.bulkBytesTotal = 0;
    this.reasons = {};
    this.anomalyTypes = {};
    // Throughput windows keyed by trace tag (`pre`, `postReboot`, `postNat`).
    this.throughput = new Map();
  }

  ensureWindow(name, simulatedMs = 0) {
    if (!this.throughput.has(name)) {
      this.throughput.set(name, {
        name,
        simulatedMs,
        bulkPackets: 0,
        acceptedBytes: 0,
        totalBytes: 0,
      });
    }
    return this.throughput.get(name);
  }

  observe(pkt, verdict) {
    this.packets += 1;
    const stale = pkt.stale === true || pkt.expired === true;
    const bytes = typeof pkt.len === 'number' ? pkt.len : segmentLength(pkt);

    if (verdict.accepted) {
      this.accepted += 1;
    } else {
      this.dropped += 1;
    }
    this.reasons[verdict.reason] = (this.reasons[verdict.reason] ?? 0) + 1;
    for (const anomaly of verdict.anomalies ?? []) {
      this.anomalyTypes[anomaly.type] = (this.anomalyTypes[anomaly.type] ?? 0) + 1;
    }

    if (stale) {
      this.staleTotal += 1;
      if (verdict.accepted) {
        this.staleAccepted += 1;
        if (verdict.enteredWindow) {
          this.staleEnteredWindow += 1;
        }
      }
    } else {
      this.validTotal += 1;
      if (!verdict.accepted) {
        this.validDropped += 1;
      }
    }

    if (pkt.stream === 'bulk') {
      this.bulkBytesTotal += bytes;
      if (verdict.accepted) {
        this.bulkBytesAccepted += bytes;
      }
      if (pkt.throughputWindow) {
        const window = this.ensureWindow(pkt.throughputWindow, pkt.windowMs ?? 0);
        window.bulkPackets += 1;
        window.totalBytes += bytes;
        if (verdict.accepted) {
          window.acceptedBytes += bytes;
        }
      }
    }
  }

  falseDropRate() {
    return this.validTotal === 0 ? 0 : this.validDropped / this.validTotal;
  }

  // Goodput in bytes per simulated millisecond for a tagged window.
  windowRate(name) {
    const window = this.throughput.get(name);
    if (!window || window.simulatedMs <= 0) {
      return null;
    }
    return window.acceptedBytes / window.simulatedMs;
  }

  snapshot() {
    return {
      packets: this.packets,
      accepted: this.accepted,
      dropped: this.dropped,
      staleTotal: this.staleTotal,
      staleAccepted: this.staleAccepted,
      staleEnteredWindow: this.staleEnteredWindow,
      validTotal: this.validTotal,
      validDropped: this.validDropped,
      falseDropRate: this.falseDropRate(),
      bulkBytesAccepted: this.bulkBytesAccepted,
      bulkBytesTotal: this.bulkBytesTotal,
      reasons: { ...this.reasons },
      anomalyTypes: { ...this.anomalyTypes },
      throughputWindows: Object.fromEntries(
        [...this.throughput.values()].map((w) => [
          w.name,
          {
            ...w,
            rateBpsSimMs: w.simulatedMs > 0 ? w.acceptedBytes / w.simulatedMs : null,
            acceptRatio: w.totalBytes > 0 ? w.acceptedBytes / w.totalBytes : null,
          },
        ]),
      ),
    };
  }
}

// Evaluate the four hard acceptance gates for one replay pass.
export function evaluateGates(metrics, memory = {}, limits = GATE_LIMITS) {
  const snap = metrics.snapshot();
  const preRate = metrics.windowRate('pre');
  const rebootRate = metrics.windowRate('postReboot');
  const natRate = metrics.windowRate('postNat');
  const rebootRatio = preRate && rebootRate ? rebootRate / preRate : null;
  const natRatio = preRate && natRate ? natRate / preRate : null;

  const correctnessPass = snap.staleEnteredWindow === limits.correctnessViolations;
  const falseDropPass = snap.falseDropRate < limits.maxFalseDropRate;
  const throughputRebootPass = rebootRatio !== null && rebootRatio >= limits.minThroughputRatio;
  const throughputNatPass = natRatio !== null && natRatio >= limits.minThroughputRatio;
  const memoryStatePass = (memory.retainedBytes ?? 0) <= limits.maxRetainedBytes;
  const heapPass = memory.heapGrowthMb === undefined || memory.heapGrowthMb <= limits.maxHeapGrowthMb;
  const boundsPass =
    (memory.ringSize ?? 0) <= (memory.maxRing ?? Infinity) &&
    (memory.pendingExtents ?? 0) <= (memory.maxPending ?? Infinity) &&
    (memory.sentTimestamps ?? 0) <= (memory.maxSent ?? Infinity);

  const gates = {
    correctness: {
      pass: correctnessPass,
      staleEnteredWindow: snap.staleEnteredWindow,
      staleAccepted: snap.staleAccepted,
      limit: limits.correctnessViolations,
      requirement: 'expired packets entering the receive window must be 0',
    },
    falseDrop: {
      pass: falseDropPass,
      falseDropRate: snap.falseDropRate,
      validPackets: snap.validTotal,
      falseDrops: snap.validDropped,
      limit: limits.maxFalseDropRate,
      requirement: 'normal-traffic false drop rate < 0.1%',
    },
    throughputReboot: {
      pass: throughputRebootPass,
      ratio: rebootRatio,
      preRateBPerMs: preRate,
      postRateBPerMs: rebootRate,
      limit: limits.minThroughputRatio,
      requirement: 'post-reboot recovered goodput >= 85% of pre-failure',
    },
    throughputNat: {
      pass: throughputNatPass,
      ratio: natRatio,
      preRateBPerMs: preRate,
      postRateBPerMs: natRate,
      limit: limits.minThroughputRatio,
      requirement: 'post-NAT recovered goodput >= 85% of pre-failure',
    },
    memory: {
      pass: memoryStatePass && heapPass && boundsPass,
      retainedBytes: memory.retainedBytes ?? null,
      limitRetainedBytes: limits.maxRetainedBytes,
      heapGrowthMb: memory.heapGrowthMb ?? null,
      limitHeapGrowthMb: limits.maxHeapGrowthMb,
      ringSize: memory.ringSize ?? null,
      pendingExtents: memory.pendingExtents ?? null,
      sentTimestamps: memory.sentTimestamps ?? null,
      requirement: 'resident model state must stay bounded as connection duration grows',
    },
  };

  const ok = Object.values(gates).every((gate) => gate.pass);
  return { ok, gates, metrics: snap };
}
