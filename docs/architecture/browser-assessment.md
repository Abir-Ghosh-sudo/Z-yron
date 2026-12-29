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
