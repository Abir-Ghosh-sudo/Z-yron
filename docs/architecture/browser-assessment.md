# Browser assessment runtime

The browser worker is an optional, isolated runtime. The core API does not import
Playwright at startup.

## Install

```bash
pip install -r apps/api/requirements-browser.txt
playwright install chromium
```

## API

`POST /api/v1/browser/assess` requires an authenticated principal with
`scan:create`, an owned unexpired immutable scope, and either the
`browser` or `authenticated_testing` test category.

Example request:

```json
{
  "scope_snapshot_id": "scope_...",
  "target_origin": "https://staging.example.test",
  "max_pages": 8,
  "login": {
    "username_selector": "input[name=username]",
    "password_selector": "input[name=password]",
    "submit_selector": "button[type=submit]",
    "success_selector": "[data-testid=account-menu]",
    "username": "test-user",
    "password": "runtime-secret"
  },
  "replay_requests": [
    {
      "url": "https://staging.example.test/api/items?page=1",
      "method": "GET",
      "query_changes": {"page": "2"}
    }
  ]
}
```

Login selectors and credentials are supplied by the caller for that run only.
Credentials, cookie values, and browser storage state are never returned or
persisted. Cookie metadata is redacted to name and security attributes.

Every navigation, subresource, XHR/fetch request, and replay URL is checked against
the immutable scope. Out-of-scope browser traffic is aborted. Replay is restricted
to GET, HEAD, and OPTIONS; query/header mutation cannot override credentials,
routing, or transport headers. State-changing form submission and POST/PUT/PATCH/
DELETE replay are deliberately unsupported.

The crawler records request/response metadata and discovers links and resource
URLs. It does not claim that a login succeeded unless an explicit
`success_selector` becomes visible. Browser runs are bounded to ten pages and
ten replay requests. Chromium must be installed in the worker image before this
endpoint can execute.


## Scan workflow integration

When an immutable scope explicitly includes both `browser` and `staging`, the
planner adds a `browser_surface_discovery` scanner task followed by the normal
evidence-review task. Credentialed login through the browser API requires both
`authenticated_testing` (or `browser`) and `staging` authorization. The worker uses the same Chromium runtime and per-request scope guard as the
browser API. It crawls at most ten pages, records bounded request/response metadata,
and discovers in-scope links, resource URLs, and API-like responses. Browser traffic
is serialized through the scope request-rate limit and capped at the lower of 60
requests or the configured per-minute allowance; replay shares that same budget. It does not
submit forms or replay state-changing methods. Scan-workflow discovery is
unauthenticated by default; credentialed login remains an explicit caller-supplied
browser API action, not an implicit scan behavior.

Sensitive query parameters are redacted in stored evidence URLs. The API and scan
worker Docker image install the optional Playwright dependency and Chromium runtime.


## Authenticated form inspection

The explicit browser API login flow keeps the Playwright context ephemeral. When a
caller supplies a post-login success selector, the API reports authentication as
confirmed only if that selector becomes visible; otherwise the login result remains
unknown or failed. During the bounded crawl, forms are inspected without submission.
Evidence contains only the in-scope form action, GET/POST classification, whether a
password field exists, and whether a field name resembles a CSRF token. POST forms
without a recognizable CSRF field are marked for manual review, not reported as
confirmed CSRF vulnerabilities. Input values, credentials, and cookie values are
never collected or persisted.


## Browser security posture evidence

For each captured response, the browser assessment summarizes missing CSP,
X-Content-Type-Options, and Referrer-Policy headers, plus HSTS on HTTPS origins.
Cookie metadata is inspected for Secure (on HTTPS), HttpOnly, and SameSite
attributes. Only cookie names and attribute flags are retained; cookie values are
never included. Missing attributes are review signals, not automatic vulnerability
confirmation, because cookie purpose and application context affect severity.


The crawler also inspects rendered DOM metadata without executing test payloads. It
counts inline event-handler attributes and `javascript:` URL attributes, retaining
only counts and page URLs. These are triage signals for manual DOM-XSS review; they
are not proof that an exploitable XSS path exists.


## Conservative validation primitives

`zyron_api.scans.safe_validation` provides deterministic, side-effect-free
evaluators for observations collected by authorized adapters:

- IDOR/access-control comparisons require two distinct authenticated principals,
  an explicit ownership assertion, a successful owner baseline, and matching
  response fingerprints before a result can be marked confirmed. A successful
  non-owner response without resource equivalence is only potential.
- Authentication-boundary checks distinguish anonymous denial from a confirmed
  authenticated control session. A 2xx anonymous response is a review signal,
  not proof that protected data was disclosed.
- Business-logic invariant checks compare caller-supplied expected outcomes and
  before/after state hashes. Stateful operations require explicit approval.
- Safe-PoC evaluation requires scope revalidation, no detected side effects, and
  repeatable observations across independent runs. Even then, a marker remains
  potential pending independent security review.

These are validation primitives, not network adapters. They do not perform IDOR,
authentication, business-logic, XXE, SSTI, LFI, RCE, or API exploit probes. The
planner must continue to report those techniques as unsupported until a separately
reviewed, scope-enforcing adapter and end-to-end tests are wired into the worker.


## Passive response-content triage and confidence policy

The `zyron_api.scans.content_triage` module can classify bounded response excerpts
already collected by an authorized adapter for XML parser, template engine, local
file and command/runtime error disclosure. It does not create requests, submit
payloads, resolve entities, execute templates, access files or run commands.
It stores only a SHA-256 fingerprint and low-confidence potential signals.

A matching response fingerprint across two principals is not sufficient to
confirm IDOR: identical public/error responses can hash identically. The paired
IDOR evaluator therefore caps this evidence at potential and requires a separate,
trusted authorization oracle before any confirmed status. Anonymous 2xx responses,
template/parser errors, and business-invariant mismatches likewise remain review
signals until an independent verifier establishes unauthorized data access or
impact.

These passive triage functions are not yet wired to a bounded response-body
collector in the browser or HTTP worker. They must not be counted as executed
XXE, SSTI, LFI, or RCE tests in scan coverage.
