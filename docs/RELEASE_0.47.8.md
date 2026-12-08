# API Sentinel 0.47.8 — Direct CI Report Integrity Validation

Direct Python integrations now receive the same report-integrity validation as command-line CI evaluation.

`evaluate_ci_report()` first applies focused shape and policy checks, then validates the complete report structure, finding digests, report digest, and supported schema before making a gate decision. This prevents an in-memory caller from modifying evidence or report fields after sealing and passing the modified report into CI without detection.

Example:

```python
from api_sentinel import load_report_file
from ci_cd_integration import evaluate_ci_report, load_ci_policy

report = load_report_file("current-report.json")
result = evaluate_ci_report(report, load_ci_policy())
```

The function does not mutate the supplied report. Current and baseline reports used for historical comparisons continue to be validated and matched to the same target. Report and policy schemas and CLI flags remain unchanged.

A report SHA-256 integrity digest is a tamper-evident consistency check, not a digital signature or proof of origin. Store report artifacts in protected CI storage.
