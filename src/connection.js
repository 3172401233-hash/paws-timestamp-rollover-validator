// Compatibility facade for the documented `src/connection.js` entry point.
// The implementation lives in `./paws.js`; `Connection` is the same state
// machine and keeps the `handlePacket / handleReboot / handleNat / markSent /
// summary` surface used by earlier scripts and tests.

export {
  PawsConnection,
  PawsConnection as Connection,
  tupleKey,
  ConnectionState,
  Decision,
  VerdictReason,
  AnomalyType,
  RecoveryAction,
} from './paws.js';

export { runScenario } from './simulator.js';
