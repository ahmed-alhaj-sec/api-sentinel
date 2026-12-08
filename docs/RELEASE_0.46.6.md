# API Sentinel 0.46.6 — Unlabelled Token Format Redaction

## Change

Central Intelligence now sanitizes credential material before returning finding text from its public Python analysis function. This closes the gap where CLI output was redacted but direct library callers could receive unredacted credential-like values inside `message`, `code`, `status`, or other bounded text fields.

The central boundary masks common authorization and bearer values, cookie headers, URL user-info, credential-style assignments (for example API keys, access/refresh tokens, secrets, and passwords), common self-identifying API-key formats, and compact JWTs even when those tokens appear without a descriptive label. Context labels are treated differently: if a principal/resource/operation/field/role/run label contains credential-like syntax, it is omitted rather than rewritten. Rewriting an identifier could create a new collision and incorrectly correlate unrelated findings. A supplied invalid alias blocks fallback to its alternate name, including singular/plural role metadata, and state-diff paths containing credential syntax are rejected.

The CLI's existing recursive report redactor remains in place as a second layer. Existing finding IDs, correlation layout, and status vocabulary are preserved.

## Compatibility

Ordinary identifiers and diagnostic text remain unchanged. Findings with credential-bearing context values remain visible in the unified findings list, but the affected context dimension is omitted; where required identifiers are absent, the finding is not correlated. No active requests are added: Central Intelligence remains offline.

## Validation

See `VERIFICATION_0.46.6.md` for exact commands, test coverage, and pending platform/device checks.
