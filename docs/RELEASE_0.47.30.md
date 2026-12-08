# API Sentinel 0.47.30 — Restore the Compatibility Workflow to the Source Archive

- Restored `.github/workflows/compatibility.yml` to the distributable source tree. It defines the documented Python 3.9–3.13 matrix on Ubuntu and macOS.
- The workflow installs the project with its development test dependency, runs the isolated test runner and synthetic authorization matrix, compiles the project, and checks the CLI entry point.
- Updated the README development-snapshot summary to identify 0.47.30 and accurately describe the 0.47.24–0.47.29 feature chain.
- Added a regression test ensuring the compatibility workflow exists in the source tree and retains its documented interpreter, OS, and verification coverage.
- This local change does not claim that GitHub-hosted jobs have run or passed; hosted execution remains pending.
