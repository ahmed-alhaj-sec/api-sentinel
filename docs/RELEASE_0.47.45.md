# API Sentinel 0.47.45 — Resource-Level Authorization Policy Drift

## Changes

Authorization Deep Analysis now compares resource identities and grant-bearing resource attributes between current and baseline policy snapshots.

- Detects resource additions and removals as review items.
- Detects ownership transfers and flags a potential security regression when owner actions are configured.
- Detects transitions to public visibility when public actions are configured.
- Detects newly shared principals when shared actions are configured, and reports removed shared principals for review.
- Detects organization-scope changes and flags a potential access expansion when the destination organization has a modeled administrator role and membership.
- Keeps access reductions and structural inventory changes as review items rather than treating them as vulnerabilities.

The comparison remains offline and model-based. It does not inspect deployed runtime permissions or treat recorded observations as proof.

## Validation

See `VERIFICATION_0.47.45.md` for focused test and packaging results. The complete repository suite and Termux verification remain release-gate work.
