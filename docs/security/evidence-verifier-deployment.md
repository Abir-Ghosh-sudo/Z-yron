# Evidence verifier deployment

The Compose stack now includes a separate, non-root `evidence-verifier` service. It is not published on a host port and is reachable only on the internal `verifier_internal` network. The API is attached to that network and uses `zyron_api.findings.verifier_client.request_verifier_attestation` to request signatures after an independently authorized verification step.

## Provision local Compose secrets

On the deployment host, from the repository root, run:

```bash
python scripts/provision_evidence_verifier_secrets.py
```

The script creates `secrets/evidence-hmac-key` and `secrets/evidence-verifier-service-token` with owner-only permissions. Both paths are ignored by Git. Never paste either value into source control, CI logs, chat, or a public `.env` file. For production, import these values into the platform secret manager and mount them at the Compose secret paths instead of keeping local files.

Set the non-secret verifier identity allowlist in the deployment environment:

```dotenv
ZYRON_EVIDENCE_VERIFIER_ID=staging-verifier-1
ZYRON_EVIDENCE_VERIFIER_IDS=staging-verifier-1
```

Then start the stack:

```bash
docker compose up -d --build evidence-verifier api
```

Check readiness from the private container network:

```bash
docker compose exec api python -c "import urllib.request; print(urllib.request.urlopen('http://evidence-verifier:9444/ready', timeout=3).status)"
```

The verifier requires a separate bearer service token. The API client reads it from the mounted Docker secret and sends it only to the internal verifier URL. The HMAC key is mounted read-only into both the API (to verify attestations) and verifier (to sign attestations). Rotate both secrets together and restart both services.

## Attestation contract

`POST /v1/attest` accepts the stable finding key, source ID, check ID, outcome, and sanitized evidence. It rejects unknown fields, oversized/nested evidence and secret-bearing keys. It signs the canonical evidence identity with HMAC-SHA256 and returns only verifier ID and signature. The API recomputes the same canonical identity and verifies the signature with constant-time comparison. A signature cannot be replayed for a changed finding, source, check, outcome or evidence.

The verifier service is an isolated signing authority; it does not itself execute DAST probes or prove that a submitted observation is true. Only the trusted internal assessment orchestration should call it after an independent validation step. Do not expose the service token to connected agents or user-controlled provider runtimes. Without a real independent validation step, a signature proves provenance of the verifier's attestation, not the truth of a vulnerability claim.

## Production secret manager

The repository does not have access to your production host, cloud account, Docker secret store, or deployment control plane. The code and Compose wiring are committed, but the actual secret values must be generated on the deployment host and stored in your chosen secret manager. The local helper is not a substitute for a managed KMS/Vault in production.
