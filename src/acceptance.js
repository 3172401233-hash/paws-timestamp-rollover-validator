// Long-replay acceptance runner. Executes the deterministic >24h script in
// three modes:
//   1. ground-truth labels + lifecycle events (the annotated trace contract);
//   2. epoch labels stripped but reboot/NAT events retained (event-only model);
//   3. neither epoch labels nor lifecycle events (pure signal inference).
// Every mode must satisfy all four gates; the reported result is the worst
// pass. A curated narrative check verifies the small scenarios as well.

import { PawsConnection } from './paws.js';
import { MetricsAccumulator, evaluateGates, GATE_LIMITS } from './metrics.js';
import { iterateLongReplay, resolveProfile, buildDemoEvents, LONG_TUPLE } from './replay.js';
import { runScenario } from './simulator.js';

function runGc() {
  try {
    if (typeof globalThis.gc === 'function') {
      globalThis.gc();
    }
  } catch {
    // gc is only available under --expose-gc; the structural state bounds
    // are enforced independently of it.
  }
}

export function runPass({
  scale = 'full',
  labels = true,
  lifecycle = true,
  sampleMemory = true,
  connectionOptions = {},
} = {}) {
  const cfg = resolveProfile(scale);
  const conn = new PawsConnection(LONG_TUPLE, {
    jumpTriggerTicks: 10_000,
    windowSize: 65_535,
    ...connectionOptions,
  });
  const metrics = new MetricsAccumulator();
  const heapSamples = [];
  let packetCount = 0;
  let eventCount = 0;

  for (const event of iterateLongReplay(cfg)) {
    eventCount += 1;
    switch (event.type) {
      case 'connect':
        break; // connection is pre-created for the long tuple
      case 'send':
        conn.markSent(event.now);
        break;
      case 'reboot':
        if (lifecycle) conn.handleReboot(event);
        break;
      case 'nat':
        if (lifecycle) conn.handleNat(event);
        break;
      case 'syn':
        if (lifecycle) conn.handleSyn(event);
        break;
      case 'packet': {
        const pkt = labels ? event : { ...event, epoch: undefined };
        const verdict = conn.handlePacket(pkt);
        metrics.observe(event, verdict);
        packetCount += 1;
        if (sampleMemory && packetCount % 10_000 === 0) {
          runGc();
          const usage = process.memoryUsage();
          heapSamples.push({
            packets: packetCount,
            heapUsedMb: Number((usage.heapUsed / 1_048_576).toFixed(2)),
            retainedBytes: conn.approxRetainedBytes(),
            ringSize: conn.ring.length,
            pendingExtents: conn.window.pending.size,
            sentTimestamps: conn.sentTimestamps.size,
          });
        }
        break;
      }
      default:
        break;
    }
  }

  runGc();
  const summary = conn.summary();
  const firstHeap = heapSamples[0]?.heapUsedMb ?? 0;
  const lastHeap = heapSamples[heapSamples.length - 1]?.heapUsedMb ?? firstHeap;
  const memory = {
    retainedBytes: summary.retainedBytes,
    ringSize: summary.ringSize,
    maxRing: conn.options.maxRing,
    pendingExtents: summary.pendingExtents,
    maxPending: conn.options.maxPending,
    sentTimestamps: summary.sentTimestamps,
    maxSent: conn.options.maxSentTimestamps,
    heapGrowthMb: Number(Math.max(0, lastHeap - firstHeap).toFixed(2)),
    heapSamples,
  };

  const evaluation = evaluateGates(metrics, memory);
  return {
    name: `${labels ? 'labeled' : 'epoch-stripped'}${lifecycle ? '+lifecycle' : '+inferred'}`,
    labels,
    lifecycle,
    seed: cfg.seed,
    packetCount,
    eventCount,
    memory,
    metrics: evaluation.metrics,
    gates: evaluation.gates,
    ok: evaluation.ok,
    connectionSummary: summary,
  };
}

export function runLongReplay(options = {}) {
  const scale = options.scale ?? 'full';
  const passes = [
    runPass({ scale, labels: true, lifecycle: true }),
    runPass({ scale, labels: false, lifecycle: true }),
    runPass({ scale, labels: false, lifecycle: false }),
  ];
  return {
    kind: 'long-replay',
    scale: typeof scale === 'string' ? scale : 'custom',
    seed: resolveProfile(scale).seed,
    ok: passes.every((pass) => pass.ok),
    passes,
  };
}

// Replay the hand-written narrative and check every `expect` annotation plus
// every explicitly stale trap packet.
export function runCuratedCheck() {
  const events = buildDemoEvents();
  const { results } = runScenario(events);
  const packetResults = results.filter((result) => result.type === 'PACKET');
  const packetEvents = events.filter((event) => event.type === 'packet');
  const checks = [];
  const mismatches = [];

  packetEvents.forEach((event, index) => {
    const result = packetResults[index];
    if (!result) {
      mismatches.push({ index, id: event.id ?? null, problem: 'missing verdict' });
      return;
    }
    if (event.expect !== undefined) {
      const expectedAccept = event.expect === 'accept';
      if (result.accepted !== expectedAccept) {
        const mismatch = {
          index,
          tsval: event.tsval,
          seq: event.seq,
          expected: event.expect,
          actual: result.accepted ? 'accept' : 'drop',
          reason: result.reason,
        };
        mismatches.push(mismatch);
      }
      checks.push({ index, expect: event.expect, accepted: result.accepted, reason: result.reason });
    }
    if (event.stale === true && result.accepted) {
      mismatches.push({
        index,
        tsval: event.tsval,
        seq: event.seq,
        problem: 'stale packet was accepted',
        reason: result.reason,
      });
    }
  });

  return {
    ok: mismatches.length === 0,
    packetChecks: checks.length,
    staleTrapsRejected: packetEvents.filter((event) => event.stale === true).length,
    checks,
    mismatches,
  };
}

export function runAcceptance(options = {}) {
  const longReplay = runLongReplay(options);
  const curated = runCuratedCheck();
  return {
    ok: longReplay.ok && curated.ok,
    limits: GATE_LIMITS,
    longReplay,
    curated,
  };
}
