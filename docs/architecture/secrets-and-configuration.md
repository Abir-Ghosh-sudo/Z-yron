# Secrets and runtime configuration

Separate non-secret operational settings (ports, limits, flags, provider selection) from secret material (signing keys, database passwords, provider credentials and encryption keys).

Local development may use an ignored .env file. Production injects secrets through a deployment secret manager/orchestrator. Never commit real values or copy production secrets into development.

Validate required configuration at startup and fail closed. Use distinct per-environment secrets and explicit rotation procedures. Keep provider credentials inside the model gateway and database credentials out of sandbox containers.

Never place secrets in URLs, job payloads, event envelopes, exception messages or audit fields. Redact authorization headers, cookies, tokens and credential-like values from logs.

Each bounded context documents settings consumed, defaults, validation and restart requirements. Unknown/deprecated settings must not silently change security posture.
