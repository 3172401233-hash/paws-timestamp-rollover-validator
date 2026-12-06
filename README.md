# paws-timestamp-rollover-validator

Analyze TCP timestamp rollover, PAWS decisions, NAT time offsets, and connection
recovery using offline packet and connection events.

The implementation targets Node.js 24.16.0 with ES Modules and `node:test`.
It does not capture live traffic or modify the host network stack.
