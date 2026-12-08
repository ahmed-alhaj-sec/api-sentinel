# API Sentinel 0.47.6 — Historical Baseline Integration in CI Gate

This release lets the offline CI evaluator compare a current integrity-validated report against an optional historical baseline in the same decision.

```bash
python3 api_sentinel.py --ci-evaluate current-report.json \
  --ci-baseline previous-report.json \
  --ci-policy examples/ci/ci-policy.json \
  --ci-format github --ci-output "$GITHUB_STEP_SUMMARY"
```

Both report files are validated before comparison. They must contain the same exact API target. New findings and confirmed security regressions fail the gate; evidence-only differences remain reviewable without automatically failing the gate. The CI result binds comparison metadata to the current report content, normalizing finding order and excluding only wall-clock generation time.

The comparison fingerprints are unkeyed SHA-256 content identifiers. They provide consistency and stale-input detection, not a digital signature or proof of report origin. Keep baseline and current report files in protected CI storage.
