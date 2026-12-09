// Drives an ordered, offline event script against PawsConnection state
// machines keyed by five-tuple. For very long scripts prefer the streaming
// acceptance runner (`src/acceptance.js`) which keeps only metrics;
// `runScenario` retains one verdict per event for demos and tests.

import { PawsConnection, tupleKey } from './paws.js';

export function runScenario(events, options = {}) {
  const connections = new Map();
  const results = [];
  const onResult = options.onResult ?? null;
  const connectionOptions = options.connection ?? {};

  const emit = (result) => {
    results.push(result);
    if (onResult) onResult(result);
  };

  for (const event of events) {
    const now = event.now ?? 0;
    if (event.type === 'connect') {
      const conn = new PawsConnection(event.tuple, {
        ...connectionOptions,
        ...(event.options ?? {}),
      });
      connections.set(tupleKey(event.tuple), conn);
      emit({ type: 'CONNECT', key: conn.key, now });
      continue;
    }

    const conn = connections.get(tupleKey(event.tuple));
    if (!conn) {
      throw new Error(`event '${event.type}' targets unknown connection ${tupleKey(event.tuple)}`);
    }

    switch (event.type) {
      case 'send':
        emit({ type: 'SEND', key: conn.key, now, tsval: conn.markSent(now) });
        break;
      case 'packet':
        emit({ type: 'PACKET', ...conn.handlePacket(event, now) });
        break;
      case 'reboot':
        emit({ type: 'EVENT', now, ...conn.handleReboot(event, now) });
        break;
      case 'nat':
        emit({ type: 'EVENT', now, ...conn.handleNat(event, now) });
        break;
      case 'syn':
        emit({ type: 'SYN', now, ...conn.handleSyn(event, now) });
        break;
      case 'reconnect':
        emit({ type: 'RECONNECT', now, ...conn.handleReconnect(event, now) });
        break;
      default:
        throw new Error(`unknown event type: ${String(event.type)}`);
    }
  }

  return { results, connections };
}
