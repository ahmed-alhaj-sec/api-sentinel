# API Sentinel 0.43.0

## Central observation input validation

Central Intelligence now checks untrusted decision observation types before comparing them with the documented `allow` and `deny` labels. Malformed arrays, objects, numbers, booleans, and null values are treated as non-comparable instead of raising a type error. State-diff enum fields are also type-checked before allowlist validation.

## Validation

- 133 targeted tests passed on Python 3.13.5 across central intelligence, workflow, integration, recheck, validation integrity, CLI, and report outputs.
- Python bytecode compilation and ZIP integrity are checked during packaging.
- Full-suite, authorization matrix, native sandbox, cross-platform, and Termux acceptance remain pending.
