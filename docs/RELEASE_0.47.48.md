# API Sentinel 0.47.48 — Central Workflow Policy Drift

## Changes

- Added offline workflow-policy baseline comparison for declared states, transitions, transition role grants, state-field mapping, and idempotent-operation declarations.
- Newly added transitions and role grants are normalized as potential security-surface expansions; removed transitions and grants are compatibility breaks. State-field and idempotency metadata changes are review items.
- Central Intelligence accepts the optional `workflow_baseline` path only when `workflow` is configured, and exports normalized findings through the existing JSON, HTML, and SARIF paths.
- The comparator ignores observation history and evaluates policy snapshots only; it does not claim that a deployed service enforces the supplied policy.

## Validation scope

Targeted workflow and Central Intelligence tests cover policy comparison, impact classification, JSON Pointer escaping, invalid-policy rejection, baseline dependency validation, and normalized source context. The complete project test workflow and Termux acceptance remain separate release gates and have not been run as part of this change.
