# Task Scope

Long-lived TCP connections can receive timestamps that appear to move backward
after a peer restart. NAT paths can also alter timestamp-derived observations.

The deliverable is a deterministic Node.js 24.16.0 state model that consumes
offline connection and packet events, validates PAWS decisions, and reports
packets that were incorrectly accepted or rejected. Tests use `node:test`, run
with `node --test`, and cover counter rollover, late packets, and reconnects.

This repository models protocol state only. It does not capture traffic or
change the host network stack.
