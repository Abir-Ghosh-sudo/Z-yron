# Tool adapter contract

Every adapter declares stable ID, name, version, supported platforms, capabilities, input/output schemas, risk class, resource profile and network requirements. Unregistered tools are unavailable.

Invocation occurs only with a policy-approved context containing scan/attempt IDs, immutable scope reference, exact targets, approved parameters, deadline, resource budget and correlation ID.

Validate input before process creation and output before persistence. Enforce limits for output bytes, lines, execution time and artifact size. Never shell-interpolate untrusted values; prefer argument arrays and controlled working directories.

Capabilities are narrow, such as static source analysis or passive HTTP metadata collection. Binary identity or command-line flags do not grant permissions. Pin versions and verify provenance. Network access is denied unless explicitly approved.

Adapters return raw evidence references and normalized observations. A separate validator determines confidence and finding status.
