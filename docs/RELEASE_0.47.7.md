# API Sentinel 0.47.7 — Verified Historical CI Comparisons

Historical CI evaluation now verifies its own inputs instead of trusting a caller-provided comparison object.

Pass the baseline report directly to the Python evaluator:

```python
from api_sentinel import load_report_file
from ci_cd_integration import evaluate_ci_report, load_ci_policy

current = load_report_file("current-report.json")
baseline = load_report_file("previous-report.json")
result = evaluate_ci_report(current, load_ci_policy(), baseline_report=baseline)
```

The evaluator recomputes the comparison from both integrity-validated reports. If a precomputed `comparison` is also supplied, it is treated as untrusted input and must exactly match the recomputed result. Supplying `comparison` without `baseline_report` is rejected.

CLI usage remains unchanged:

```bash
python3 api_sentinel.py --ci-evaluate current-report.json \\
  --ci-baseline previous-report.json \\
  --ci-policy examples/ci/ci-policy.json \\
  --ci-format github --ci-output "$GITHUB_STEP_SUMMARY"
```

The baseline is required to verify historical comparison claims. SHA-256 report digests provide consistency and stale-input detection, not digital signatures or proof of report origin. Keep baseline and current reports in protected CI storage.
