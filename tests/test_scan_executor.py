from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from zyron_api.policy.scope import (
    AuthorizationDeclaration,
    AuthorizedTarget,
    ScopeSnapshot,
)
from zyron_api.scans import executor


def make_scope(owner_id: str = "user-1") -> ScopeSnapshot:
    return ScopeSnapshot(
        snapshot_id="scope_test",
        owner_id=owner_id,
        created_at=datetime.now(UTC),
        authorization=AuthorizationDeclaration(
            authorization_ref="auth-123",
            authorized_by="owner",
            confirmed=True,
            valid_until=datetime.now(UTC) + timedelta(hours=1),
        ),
        targets=(AuthorizedTarget(origin="https://example.com"),),
        allowed_test_categories=("passive",),
    )


@pytest.mark.asyncio
async def test_executor_loads_owned_scope_and_records_bounded_header_evidence(monkeypatch):
    scan_id = uuid4()
    snapshot = make_scope()
    get_scope = AsyncMock(return_value=snapshot)
    head = AsyncMock(return_value=(
        200,
        {"strict-transport-security": "max-age=31536000"},
        "1.1.1.1",
        [],
    ))
    record = AsyncMock()
    findings = AsyncMock()
    monkeypatch.setattr(executor, "get_scope_snapshot", get_scope)
    monkeypatch.setattr(executor, "_head", head)
    monkeypatch.setattr(executor, "record_scan_evidence", record)
    monkeypatch.setattr(executor, "record_security_header_findings", findings)
    monkeypatch.setattr(executor, "persist_planned_task", AsyncMock())
    monkeypatch.setattr(executor, "finish_planned_task", AsyncMock())
    monkeypatch.setattr(executor, "record_normalized_evidence", AsyncMock())
    monkeypatch.setattr(executor, "record_pipeline_finding", AsyncMock())
    monkeypatch.setattr(executor, "remediation_with_rag", AsyncMock(return_value=None))

    await executor.execute_scan({
        "scan_id": scan_id,
        "requested_by": "user-1",
        "scope_snapshot_id": "scope_test",
    })

    get_scope.assert_awaited_once_with("scope_test", owner_id="user-1")
    head.assert_awaited_once_with("https://example.com")
    assert record.await_count >= 3
    findings.assert_awaited_once()
    evidence = next(call.kwargs for call in record.await_args_list if call.kwargs["check_id"] == executor.CHECK_ID)
    assert evidence["scan_id"] == scan_id
    assert evidence["outcome"] == "observed"
    assert evidence["details"]["http_status"] == 200
    assert evidence["details"]["redirect_followed"] is False
    assert "content-security-policy" in evidence["details"]["missing_security_headers"]


@pytest.mark.asyncio
async def test_executor_fails_closed_when_scope_is_not_owned(monkeypatch):
    monkeypatch.setattr(executor, "get_scope_snapshot", AsyncMock(return_value=None))
    head = AsyncMock()
    monkeypatch.setattr(executor, "_head", head)

    with pytest.raises(ValueError, match="scope"):
        await executor.execute_scan({
            "scan_id": uuid4(),
            "requested_by": "user-1",
            "scope_snapshot_id": "scope_missing",
        })
    head.assert_not_awaited()


@pytest.mark.asyncio
async def test_executor_refuses_non_passive_categories(monkeypatch):
    snapshot = make_scope()
    snapshot = snapshot.model_copy(update={"allowed_test_categories": ("sast",)})
    monkeypatch.setattr(executor, "get_scope_snapshot", AsyncMock(return_value=snapshot))
    monkeypatch.setattr(executor, "persist_planned_task", AsyncMock())
    monkeypatch.setattr(executor, "finish_planned_task", AsyncMock())
    head = AsyncMock()
    monkeypatch.setattr(executor, "_head", head)

    with pytest.raises(RuntimeError, match="NO_SUPPORTED_SCANNER_FOR_SCOPE"):
        await executor.execute_scan({
            "scan_id": uuid4(),
            "requested_by": "user-1",
            "scope_snapshot_id": "scope_test",
        })
    head.assert_not_awaited()


def test_http_does_not_report_hsts_as_missing():
    missing = executor._missing_security_headers({}, "http")
    assert "strict-transport-security" not in missing
    assert "content-security-policy" in missing


def test_https_reports_hsts_when_absent():
    missing = executor._missing_security_headers({}, "https")
    assert "strict-transport-security" in missing

def test_server_disclosure_is_reported_without_exposing_values():
    assert executor._server_disclosure({"server": "nginx/1.2", "x-powered-by": "PHP"}) == ["server", "x-powered-by"]



def test_cookie_assessment_reports_missing_security_attributes():
    assert set(executor._cookie_issues({"set-cookie": "sid=redacted; Path=/" })) == {
        "cookie-missing-secure", "cookie-missing-httponly", "cookie-missing-samesite"
    }



def test_cache_assessment_flags_public_cookie_response():
    assert executor._cache_issues({"cache-control": "public, max-age=60", "set-cookie": "sid=redacted"}) == [
        "personalized-response-publicly-cacheable"
    ]



def test_csp_assessment_flags_unsafe_directives():
    issues = executor._csp_issues({"content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'"})
    assert set(issues) == {"csp-unsafe-inline", "csp-unsafe-eval"}



def test_cors_assessment_flags_wildcard_credentials():
    assert executor._cors_issues({
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "true",
    }) == ["cors-wildcard-with-credentials"]



def test_hsts_assessment_requires_sufficient_max_age_on_https():
    assert executor._hsts_issues({}, "https") == ["hsts-absent"]
    assert executor._hsts_issues({"strict-transport-security": "max-age=31536000"}, "https") == []
    assert executor._hsts_issues({}, "http") == []



def test_referrer_policy_assessment_flags_weak_and_missing_values():
    assert executor._referrer_policy_issues({}) == ["referrer-policy-absent"]
    assert executor._referrer_policy_issues({"referrer-policy": "unsafe-url"}) == ["referrer-policy-weak"]



def test_permissions_policy_assessment_flags_wildcard():
    assert executor._permissions_policy_issues({"permissions-policy": "camera=*, microphone=()"}) == [
        "permissions-policy-wildcard"
    ]



def test_status_assessment_is_informational_not_a_vulnerability_claim():
    assert executor._status_issues(503) == ["http-server-error"]
    assert executor._status_issues(403) == ["http-access-restricted"]
    assert executor._status_issues(200) == []



@pytest.mark.asyncio
async def test_executor_persists_passive_assessment_without_following_redirects(monkeypatch):
    snapshot = make_scope()
    monkeypatch.setattr(executor, "get_scope_snapshot", AsyncMock(return_value=snapshot))
    monkeypatch.setattr(executor, "_head", AsyncMock(return_value=(
        302,
        {"server": "example", "content-security-policy": "default-src * 'unsafe-inline'",
         "access-control-allow-origin": "*", "access-control-allow-credentials": "true"},
        "93.184.216.34",
        [],
    )))
    monkeypatch.setattr(executor, "record_security_header_findings", AsyncMock())
    monkeypatch.setattr(executor, "persist_planned_task", AsyncMock())
    monkeypatch.setattr(executor, "finish_planned_task", AsyncMock())
    monkeypatch.setattr(executor, "record_normalized_evidence", AsyncMock())
    monkeypatch.setattr(executor, "record_pipeline_finding", AsyncMock())
    monkeypatch.setattr(executor, "remediation_with_rag", AsyncMock(return_value={"recommendation": "test"}))
    record = AsyncMock()
    monkeypatch.setattr(executor, "record_scan_evidence", record)

    await executor.execute_scan({
        "scan_id": uuid4(), "requested_by": "user-1", "scope_snapshot_id": "scope_test"
    })

    details = next(call.kwargs["details"] for call in record.await_args_list if call.kwargs["check_id"] == executor.CHECK_ID)
    assert details["redirect_followed"] is False
    assert "server" in details["passive_assessment_issues"]
    assert "csp-unsafe-inline" in details["passive_assessment_issues"]
    assert "cors-wildcard-with-credentials" in details["passive_assessment_issues"]

def test_cookie_assessment_does_not_accept_substring_as_secure_attribute():
    issues = executor._cookie_issues({
        "set-cookie": "sid=abc; insecure=true; httponly; samesite=lax"
    })
    assert issues == ["cookie-missing-secure"]


def test_cookie_assessment_checks_each_cookie_independently():
    issues = executor._cookie_issues({
        "set-cookie": (
            "session=redacted; Secure; HttpOnly; SameSite=Lax\n"
            "preference=redacted; Secure"
        )
    })
    assert issues == ["cookie-missing-httponly", "cookie-missing-samesite"]


def test_cookie_assessment_accepts_exact_case_insensitive_attributes():
    assert executor._cookie_issues({
        "set-cookie": "sid=redacted; sEcUrE; hTtPoNlY; sAmEsItE=Strict"
    }) == []


def test_browser_assessment_normalizes_only_known_security_indicators():
    browser_result = {
        "cookie_security_findings": [
            {"issues": ["secure-attribute-absent", "unknown-value", "httponly-attribute-absent"]},
            {"issues": ["samesite-none-without-secure"]},
        ],
        "dom_security_findings": [
            {"type": "inline-event-handlers-present"},
            {"type": "javascript-url-attributes-present"},
            {"type": "arbitrary-page-content"},
        ],
    }

    assert executor._browser_issue_indicators(browser_result) == [
        "cookie-httponly-attribute-absent",
        "cookie-samesite-none-without-secure",
        "cookie-secure-attribute-absent",
        "dom-inline-event-handler",
        "dom-javascript-url",
    ]


def test_browser_assessment_empty_metadata_has_no_security_findings():
    assert executor._browser_issue_indicators({}) == []
