# API Sentinel 0.47.64 — Central report integrity checksum

## What changed

Central Intelligence reports now include `central_report_sha256`, which fingerprints the report payload: findings, correlations, summaries, source-report metadata, optional resource-graph metadata, evidence summaries, engine summaries, and limitations. The checksum excludes its own field and the derived `provenance_integrity` object to avoid circular hashing. Version-3 provenance checks recompute the checksum, detect missing or modified report payloads, and mark the report `review_required`.

HTML and SARIF recompute the live audit, including the report checksum status. The central CLI returns `EXIT_UNDETERMINED` when the integrity audit needs review, even if there are no findings. Legacy reports with no top-level checksum remain readable and are explicitly reported as `not_available`.

## Assurance boundary

SHA-256 checksums are unkeyed. They detect payload changes only while the original checksum remains trusted; a party able to rewrite both the report and checksum can recompute them. They are not digital signatures, identity verification, or proof of evidence custody. The report checksum intentionally does not cover the derived provenance summary; renderers recalculate that summary from the report content.
