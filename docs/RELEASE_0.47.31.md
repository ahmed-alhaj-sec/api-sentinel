# API Sentinel 0.47.31 — Field Authorization and Workflow Evidence Linking

Central Intelligence now exposes an explicit, report-local link between a field-authorization finding and a validated workflow state-diff entry when all of the following are true:

- Both findings belong to the same validated principal, resource, and test-run correlation.
- The field label is a safe JSON Pointer.
- The pointer exactly matches a non-truncation path in the validated, value-free state diff.

Each link identifies the source field finding and state-diff finding, matched path, change kind, field action, sensitivity, severity, source engine, and whether the diff is complete. The report summary includes the total number of these links, and the Central HTML report displays them.

These links are evidence navigation aids only. A matching path does not prove that a specific operation caused the change, does not establish that the observed change was unauthorized, and does not independently confirm a vulnerability. Incomplete diffs remain marked as incomplete. Sensitive paths and invalid diffs are excluded, and different test runs are never joined.

The JSON report keeps its existing version and existing fields; the new summary and correlation members are additive. Analysis remains local/offline and does not send API requests or mutate a target system.
