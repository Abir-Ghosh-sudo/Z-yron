"""Deterministic, evidence-linked remediation guidance with optional RAG context."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Remediation:
    title: str
    recommendation: str
    verification: str
    references_query: str


_GUIDANCE: dict[int, Remediation] = {
    23: Remediation("Restrict cross-origin resource sharing",
        "Allow only trusted, exact origins; never combine wildcard origins with credentials; validate requested methods and headers.",
        "Use controlled browser-origin fixtures to verify trusted origins succeed and untrusted origins receive no permissive CORS response.",
        "OWASP CORS misconfiguration exact origin allowlist credentialed requests"),
    21: Remediation("Harden JWT validation",
        "Allow-list signing algorithms; verify signature, issuer, audience, expiry and trusted key source. Reject unsigned or algorithm-confused tokens.",
        "Add negative tests for invalid signatures, issuer/audience mismatch, expired tokens and disallowed algorithms.",
        "JWT validation algorithm confusion issuer audience JWKS security guidance"),
    22: Remediation("Harden OAuth/OIDC transaction validation",
        "Require PKCE S256, bind state to the initiating browser session, validate nonce and issuer, and use exact registered redirect URI matching.",
        "Replay invalid state/nonce and redirect mismatch fixtures; verify the callback rejects each case.",
        "OAuth 2.1 PKCE S256 state nonce redirect URI OIDC security best current practice"),
    39: Remediation("Enforce server-side authorization",
        "Apply deny-by-default authorization to every resource operation and compare the authenticated principal's role with the resource policy.",
        "Run paired low-privilege and authorized control identities against the same synthetic resource.",
        "OWASP authorization privilege escalation object level authorization"),
    14: Remediation("Normalize HTTP message framing",
        "Use one well-maintained HTTP parser across proxy and origin; reject ambiguous message framing and close connections on parse errors.",
        "Run parser differential regression fixtures in an isolated staging topology.",
        "HTTP request smuggling parser differential RFC 9112"),
    34: Remediation("Make cache keys cover response variation",
        "Ensure every response-affecting request input is represented in the cache key or is rejected; avoid shared caching of personalized responses.",
        "Compare cache keys and response fingerprints using isolated synthetic accounts and cache fixtures.",
        "web cache poisoning cache key unkeyed input remediation"),
    35: Remediation("Prevent caching of personalized routes",
        "Mark authenticated and personalized responses private or no-store; ensure static-suffix routing does not change cache policy.",
        "Verify cache behavior using synthetic identities and a clean staging cache.",
        "web cache deception personalized content cache control remediation"),
    36: Remediation("Remove dangling DNS and provider bindings",
        "Remove unused DNS records or reclaim the referenced provider resource; maintain an inventory of owned DNS names.",
        "Re-check DNS and provider ownership using authorized account evidence; a dangling CNAME alone is not proof.",
        "subdomain takeover dangling DNS provider ownership remediation"),
    37: Remediation("Make state transitions atomic and idempotent",
        "Enforce invariants in the database transaction, use unique idempotency keys, and lock or serialize conflicting state transitions.",
        "Repeat concurrent synthetic operations and assert exactly one committed effect.",
        "race condition atomic transaction idempotency database remediation"),
    38: Remediation("Enforce business workflow invariants",
        "Validate every state transition server-side against the actor, current state and allowed transition graph; do not trust client-supplied prices or status.",
        "Replay invalid workflow transitions with synthetic identities and assert no state change.",
        "business logic security workflow state transition validation"),
    41: Remediation("Defend against DNS rebinding",
        "Resolve and validate all destination addresses immediately before connection; reject loopback, private, link-local and reserved ranges; pin validated addresses and re-check every redirect or connection target.",
        "Use a controlled test domain with alternating public and private fixture answers and verify that private destinations are always rejected.",
        "DNS rebinding defense address validation DNS pinning server side request forgery"),
    40: Remediation("Minimize information disclosure",
        "Remove unnecessary server/version headers and ensure diagnostics, stack traces, secrets and internal metadata are not returned to clients.",
        "Scan synthetic error responses and metadata endpoints for canary values; never use real secrets as test markers.",
        "OWASP information disclosure error handling security"),
}


def remediation_for(technique_id: int) -> Remediation | None:
    """Return deterministic baseline guidance; callers may enrich it with cited RAG."""
    return _GUIDANCE.get(technique_id)



async def remediation_with_rag(*, owner_id: str, technique_id: int) -> dict[str, object] | None:
    """Enrich deterministic remediation with owner-scoped, ranked RAG citations.

    RAG passages are returned as references only; they are untrusted context and never
    executed or allowed to override the deterministic remediation baseline.
    """
    from zyron_api.rag.engine import embed_texts, embedding_model_name
    from zyron_api.rag.ranking import rank_candidates
    from zyron_api.persistence.rag import retrieve_chunks

    base = remediation_for(technique_id)
    if base is None:
        return None
    references: list[dict[str, object]] = []
    try:
        vectors = await embed_texts([base.references_query])
        candidates = await retrieve_chunks(
            owner_id=owner_id, project_id=None, query=base.references_query,
            limit=12, query_vector=vectors[0] if vectors else None,
        )
        ranked, _ = rank_candidates(
            candidates, query=base.references_query,
            query_vector=vectors[0] if vectors else None,
            embedding_model=embedding_model_name(),
        )
        references = [
            {"chunk_id": item["chunk_id"], "title": item["title"],
             "score": item["score"], "excerpt": item["excerpt"][:800]}
            for item in ranked[:3]
        ]
    except Exception:
        # Knowledge retrieval is an enrichment layer. The safe deterministic
        # recommendation remains available when the RAG store is offline.
        references = []
    return {
        "title": base.title,
        "recommendation": base.recommendation,
        "verification": base.verification,
        "knowledge_references": references,
        "rag_mode": "hybrid_retrieval" if references else "deterministic_fallback",
    }
