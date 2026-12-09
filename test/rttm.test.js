import test from 'node:test';
import assert from 'node:assert/strict';
import { RttEstimator } from '../src/rttm.js';
import { BoundedMap } from '../src/bounded.js';

test('RttEstimator produces RFC 6298-style estimates', () => {
  const rttm = new RttEstimator();
  const first = rttm.sample(100);
  assert.equal(first.srtt, 100);
  assert.equal(first.rttvar, 50);
  assert.ok(first.rto >= 200); // clamped to minRto
  const second = rttm.sample(120);
  assert.ok(second.srtt > 100 && second.srtt < 120);
  assert.equal(rttm.samples, 2);
  assert.throws(() => rttm.sample(-1), RangeError);
});

test('BoundedMap evicts oldest entries and stays at capacity', () => {
  const map = new BoundedMap(3);
  map.set('a', 1);
  map.set('b', 2);
  map.set('c', 3);
  map.set('d', 4);
  assert.equal(map.size, 3);
  assert.equal(map.has('a'), false);
  assert.equal(map.get('d'), 4);
  assert.equal(map.evictions, 1);
  map.set('b', 20); // existing key updates without eviction
  assert.equal(map.get('b'), 20);
  map.clear();
  assert.equal(map.size, 0);
});
