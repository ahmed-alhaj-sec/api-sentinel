# API Sentinel 0.47.38 — Principal Lifecycle Authorization Drift

## Changes

Authorization policy comparison now reports principals that are added or removed between the baseline and current models. A newly added principal is classified as a potential security regression when the current model gives it an explicit role permission, a matching organization-admin permission, resource ownership, or shared-resource access. If no modeled grant is found, the addition remains a review item. Removing a principal is also shown for review rather than described as an access expansion.

The comparison remains offline and model-based. It excludes recorded runtime observations and does not comprehensively diff resource additions/removals. A policy delta is not proof of deployed runtime access.

## Validation

The focused authorization matrix, runtime policy, field-authorization, and central-intelligence test groups completed with 147 passing tests. Packaging and verification details are in `VERIFICATION_0.47.38.md`.
