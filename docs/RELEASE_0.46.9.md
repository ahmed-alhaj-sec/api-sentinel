# API Sentinel 0.46.9 — Order-Independent Historical Comparison

This release fixes a false-regression case in offline report comparison. When multiple findings shared the same identity, the previous implementation paired current and baseline findings by their array positions. Reordering those findings could therefore classify identical states as changed.

The comparison now pairs exact canonical finding states first. Any remaining unmatched findings under the same identity are deterministically paired by canonical state ordering and reported as changed; excess current/baseline findings remain new/resolved.

The comparison output schema, report JSON schema, finding identity dimensions, and CLI exit behavior remain unchanged.
