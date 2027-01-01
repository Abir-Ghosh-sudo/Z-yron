import json

import httpx
import pytest

from zyron_api.security_testing.staging_validation import (
    StagingValidationError, validate_staging_control,
)


@pytest.mark.asyncio
async def test_staging_validation_sends_only_fixed_get_and_verifies_nonce(monkeypatch):
    monkeypatch.setenv("ZYRON_STAGING_ALLOWED_ORIGINS", "https://staging.example.test")
    observed = {}

    async def handler(request):
        observed["method"] = request.method
        observed["url"] = str(request.url)
        observed["authorization"] = request.headers["X-Zyron-Authorization-Id"]
        observed["check"] = request.headers["X-Zyron-Validation-Id"]
        return httpx.Response(200, json={
            "nonce": request.headers["X-Zyron-Nonce"],
            "check_id": request.headers["X-Zyron-Validation-Id"],
            "result": "safe_control_verified",
        })

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    result = await validate_staging_control(
        origin="https://staging.example.test",
        check_id="sqli-control",
        authorization_id="approval-123",
        client=client,
    )
    await client.aclose()
    assert result["status"] == "verified"
    assert observed == {
        "method": "GET",
        "url": "https://staging.example.test/.well-known/zyron-staging-validation",
        "authorization": "approval-123",
        "check": "sqli-control",
    }


@pytest.mark.asyncio
async def test_staging_validation_fails_closed_for_unapproved_origin(monkeypatch):
    monkeypatch.setenv("ZYRON_STAGING_ALLOWED_ORIGINS", "https://approved.example.test")
    with pytest.raises(StagingValidationError, match="not explicitly allowlisted"):
        await validate_staging_control(
            origin="https://other.example.test",
            check_id="xss-control",
            authorization_id="approval-123",
        )


@pytest.mark.asyncio
async def test_staging_validation_rejects_redirects_and_wrong_nonce(monkeypatch):
    monkeypatch.setenv("ZYRON_STAGING_ALLOWED_ORIGINS", "https://staging.example.test")
    async def redirect(_request):
        return httpx.Response(302, headers={"Location": "https://elsewhere.example.test"})
    client = httpx.AsyncClient(transport=httpx.MockTransport(redirect))
    with pytest.raises(StagingValidationError, match="redirects are forbidden"):
        await validate_staging_control(
            origin="https://staging.example.test",
            check_id="xss-control",
            authorization_id="approval-123",
            client=client,
        )
    await client.aclose()

    async def bad_nonce(request):
        return httpx.Response(200, json={
            "nonce": "wrong", "check_id": request.headers["X-Zyron-Validation-Id"],
            "result": "safe_control_verified",
        })
    client = httpx.AsyncClient(transport=httpx.MockTransport(bad_nonce))
    with pytest.raises(StagingValidationError, match="nonce"):
        await validate_staging_control(
            origin="https://staging.example.test",
            check_id="xss-control",
            authorization_id="approval-123",
            client=client,
        )
    await client.aclose()


@pytest.mark.asyncio
async def test_staging_validation_rejects_unknown_check_and_loopback(monkeypatch):
    monkeypatch.setenv("ZYRON_STAGING_ALLOWED_ORIGINS", "https://staging.example.test")
    with pytest.raises(StagingValidationError, match="Unsupported"):
        await validate_staging_control(
            origin="https://staging.example.test",
            check_id="arbitrary-payload",
            authorization_id="approval-123",
        )
    with pytest.raises(StagingValidationError):
        await validate_staging_control(
            origin="https://127.0.0.1",
            check_id="xss-control",
            authorization_id="approval-123",
        )
