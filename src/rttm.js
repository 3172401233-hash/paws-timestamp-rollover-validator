// RTTM: Jacobson/Karels round-trip-time estimator (RFC 6298).

export class RttEstimator {
  constructor({
    alpha = 1 / 8,
    beta = 1 / 4,
    minRtoMs = 200,
    maxRtoMs = 60_000,
    clockGranularityMs = 1,
    initialRtoMs = 1_000,
  } = {}) {
    this.alpha = alpha;
    this.beta = beta;
    this.minRtoMs = minRtoMs;
    this.maxRtoMs = maxRtoMs;
    this.clockGranularityMs = clockGranularityMs;
    this.srtt = null;
    this.rttvar = null;
    this.rto = initialRtoMs;
    this.samples = 0;
  }

  sample(rttMs) {
    if (!Number.isFinite(rttMs) || rttMs < 0) {
      throw new RangeError(`RTT sample must be a non-negative number, got ${rttMs}`);
    }
    this.samples += 1;
    if (this.srtt === null) {
      this.srtt = rttMs;
      this.rttvar = rttMs / 2;
    } else {
      this.rttvar = (1 - this.beta) * this.rttvar + this.beta * Math.abs(this.srtt - rttMs);
      this.srtt = (1 - this.alpha) * this.srtt + this.alpha * rttMs;
    }
    this.rto = Math.min(
      this.maxRtoMs,
      Math.max(this.minRtoMs, this.srtt + Math.max(this.clockGranularityMs, 4 * this.rttvar)),
    );
    return { sample: rttMs, srtt: this.srtt, rttvar: this.rttvar, rto: this.rto };
  }

  summary() {
    return { samples: this.samples, srtt: this.srtt, rttvar: this.rttvar, rto: this.rto };
  }
}
