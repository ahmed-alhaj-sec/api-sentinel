# API Sentinel 0.47.40 — GraphQL Schema Compatibility Drift

## Changes

GraphQL Intelligence can now compare a current SDL or introspection JSON schema with a prior baseline. The comparison retains full type wrappers such as `[User!]!` and detects changes to root types, types, object/interface/input fields, field and argument type signatures, required arguments, enum values and union members. Required input fields and removed schema members are treated as breaking review leads; additive enum and union members remain review items because exhaustive client logic can be affected.

The direct CLI option is `--graphql-baseline`. Central Intelligence accepts the auxiliary `graphql_baseline` input alongside `graphql`, emits normalized `graphql-compatibility-*` findings, and retains the native schema path, impact and `protocol_scope: schema` metadata. The baseline is resolved relative to the central config file, like other inputs.

The implementation is offline: it does not query endpoints or execute operations. It does not analyze directives, resolver behavior, runtime enforcement, or whether a deployed client uses a changed field. Compatibility impact is a static review classification, not proof of a production break.

The source archive also includes root-scoped `.gitignore` protections for local credential files, virtual environments, caches and generated reports. The synthetic example identity file remains included.

## Validation

See `VERIFICATION_0.47.40.md` for exact test and packaging results. Full repository, Termux, Windows and macOS execution remain separate release-gate work unless explicitly recorded there.
