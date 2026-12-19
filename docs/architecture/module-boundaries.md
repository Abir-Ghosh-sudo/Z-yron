# Module boundaries

Z-yron uses a modular monolith for domain/application logic and separate API, worker and sandbox processes for runtime isolation.

| Context | Owns | Does not own |
|---|---|---|
| Identity/access | users, credentials, sessions, roles, permissions | project scope or scanner execution |
| Projects | metadata, ownership, authorization declarations | independent proof of third-party ownership |
| Scope policy | canonical targets, exclusions, immutable snapshots | tool process lifecycle |
| Scan application | requests, transitions, orchestration | process isolation |
| Tool registry | tool identity, version, capabilities, schemas | authorization decisions |
| Worker runtime | job claims, execution supervision, result submission | user identity |
| Sandbox | process, filesystem and network isolation | durable business records |
| Evidence/findings | normalized evidence, validation, finding lifecycle | raw agent assertions as confirmed findings |
| Agent runtime | bounded planning and interpretation | authorization or unrestricted shell |
| Model gateway | optional provider routing | security policy |
| Reporting | evidence-backed projections and exports | source evidence mutation |

Current API mapping: auth, projects, scopes, scans, agents, providers, security_testing, policy and persistence. The packages/ directories are architectural seams/scaffolding, not proof of complete runtime modules. Extract services only when scaling, isolation, ownership or release cadence justifies the cost.
