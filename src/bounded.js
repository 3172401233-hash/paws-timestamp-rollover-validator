// Fixed-capacity FIFO map. The PAWS model must keep its resident state
// independent of connection duration; every per-flow auxiliary table uses
// this so a long-lived, one-way flow cannot grow memory without bound.

export class BoundedMap {
  constructor(capacity = 1024) {
    if (!Number.isInteger(capacity) || capacity < 1) {
      throw new RangeError('BoundedMap capacity must be a positive integer');
    }
    this.capacity = capacity;
    this.map = new Map();
    this.evictions = 0;
  }

  get size() {
    return this.map.size;
  }

  has(key) {
    return this.map.has(key);
  }

  get(key) {
    return this.map.get(key);
  }

  delete(key) {
    return this.map.delete(key);
  }

  clear() {
    this.map.clear();
  }

  set(key, value) {
    if (this.map.has(key)) {
      this.map.set(key, value);
      return this;
    }
    if (this.map.size >= this.capacity) {
      const oldestKey = this.map.keys().next().value;
      this.map.delete(oldestKey);
      this.evictions += 1;
    }
    this.map.set(key, value);
    return this;
  }

  // Rough retained-byte estimate for the memory gate.
  approxBytes(entryBytes = 96) {
    return this.map.size * entryBytes;
  }
}
