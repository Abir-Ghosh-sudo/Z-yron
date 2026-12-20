# Scan report contract

The authenticated `GET /api/v1/scans/{scan_id}/report` endpoint returns a deterministic
summary of persisted findings together with the scan's supporting evidence records.

## Authorization and data boundaries

- The API first resolves the scan using both its identifier and the authenticated requester.
- Findings and evidence are independently queried through owner-scoped repository methods.
- A missing or foreign-owned scan is returned as `404`; the report does not disclose whether
  another account owns the identifier.
- The report is read-only. It does not execute tools, upgrade confidence, or mark a finding
  confirmed.

## Response sections

- `scan`: persisted lifecycle metadata.
- `summary`: deterministic counts by severity and triage status.
- `findings`: persisted findings, including their evidence references and remediation.
- `evidence`: bounded, structured records captured by workers.
- `coverage`: returned record counts, limit indicators, and current scan status.
- `limitations`: explicit warnings that persisted output is not proof that every possible
  security test was executed.

Both findings and evidence are capped at 500 records per response. A corresponding
`*_limit_reached` field is set when the cap is reached; clients should not interpret the
response as exhaustive in that case. The report version is incremented when its contract
changes incompatibly or adds a new report section.
