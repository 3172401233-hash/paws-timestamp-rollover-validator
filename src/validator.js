// Scores a replayed script against per-packet ground-truth annotations
// (`expect: 'accept' | 'drop'`) and reports the packets the state machine
// got wrong. This is the "reports packets that were incorrectly accepted or
// rejected" entry point used by tests and tooling.

import { runScenario } from './simulator.js';

export function scoreExpectations(events, results) {
  const packetEvents = events.filter((event) => event.type === 'packet');
  const packetResults = results.filter((result) => result.type === 'PACKET');
  const scored = [];
  const mismatches = [];

  packetEvents.forEach((event, index) => {
    const result = packetResults[index];
    if (!result) {
      mismatches.push({ index, problem: 'missing verdict' });
      return;
    }
    if (event.expect !== 'accept' && event.expect !== 'drop') {
      return;
    }
    const expectedAccept = event.expect === 'accept';
    const ok = result.accepted === expectedAccept;
    scored.push({
      index,
      id: event.id ?? null,
      expect: event.expect,
      accepted: result.accepted,
      reason: result.reason,
      ok,
    });
    if (!ok) {
      mismatches.push({
        index,
        id: event.id ?? null,
        tsval: event.tsval ?? null,
        seq: event.seq ?? null,
        expected: event.expect,
        actual: result.accepted ? 'accept' : 'drop',
        reason: result.reason,
        kind: expectedAccept ? 'ERRONEOUS_DROP' : 'ERRONEOUS_ACCEPT',
      });
    }
  });

  return {
    total: scored.length,
    matched: scored.filter((item) => item.ok).length,
    erroneousDrops: mismatches.filter((item) => item.kind === 'ERRONEOUS_DROP').length,
    erroneousAccepts: mismatches.filter((item) => item.kind === 'ERRONEOUS_ACCEPT').length,
    mismatches,
    scored,
  };
}

export function validateEvents(events, options = {}) {
  const scenario = runScenario(events, options);
  const score = scoreExpectations(events, scenario.results);
  return { ...scenario, score };
}
