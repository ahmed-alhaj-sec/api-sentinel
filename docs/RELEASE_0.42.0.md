# API Sentinel 0.42.0

## Central engine summary boundary hardening

Central Intelligence now treats each engine summary as untrusted report data. It retains only bounded scalar metrics and one level of bounded scalar counters. Sensitive-looking keys, arbitrary objects, arrays, control characters, oversized strings and integers, and non-finite floats are omitted.

The README development snapshot, package metadata, and CLI version are aligned at 0.42.0.

## Validation

- 131 targeted tests passed across central intelligence, workflow, integration, recheck, validation integrity, CLI and report outputs.
- All four configured offline adapters ran together against bundled examples, producing five findings. The examples did not share matching principal/resource pairs, so no cross-engine correlations were claimed.
- Python bytecode compilation completed successfully.
- Full-suite, authorization matrix, native sandbox, cross-platform, and Termux acceptance remain pending.
