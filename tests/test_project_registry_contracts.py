from datetime import UTC, datetime, timedelta
import pytest
from pydantic import ValidationError
from zyron_api.projects.models import AuthorizationAttestation, ProjectCreate, ProjectKind

def test_project_name_is_normalized_and_extra_fields_rejected() -> None:
    project = ProjectCreate(name="  Shop   API ", kind=ProjectKind.LOCAL)
    assert project.name == "Shop API"
    with pytest.raises(ValidationError):
        ProjectCreate(name="Shop", kind=ProjectKind.LOCAL, owner_id="attacker")

def test_github_project_requires_secure_repository_url() -> None:
    project = ProjectCreate(name="Store", kind=ProjectKind.GITHUB, repository_url="https://github.com/example/store")
    assert str(project.repository_url).startswith("https://")
    with pytest.raises(ValidationError):
        ProjectCreate(name="Store", kind=ProjectKind.GITHUB, repository_url="http://github.com/example/store")

def test_web_and_api_target_origins_are_normalized_and_restricted() -> None:
    project = ProjectCreate(name="Store API", kind=ProjectKind.API, targets=[{"origin": "https://API.example.com:443/"}])
    assert project.targets[0].origin == "https://api.example.com"
    with pytest.raises(ValidationError):
        ProjectCreate(name="Store API", kind=ProjectKind.API, targets=[{"origin": "https://api.example.com/admin?x=1"}])

def test_authorization_attestation_requires_explicit_confirmation_and_future_expiry() -> None:
    valid = AuthorizationAttestation(authorization_ref="ticket-123", authorized_by="security-owner",
        valid_until=datetime.now(UTC) + timedelta(days=2), confirm_authority=True)
    assert valid.confirm_authority is True
    with pytest.raises(ValidationError):
        AuthorizationAttestation(authorization_ref="ticket-123", authorized_by="security-owner",
            valid_until=datetime.now(UTC) + timedelta(days=2), confirm_authority=False)
    with pytest.raises(ValidationError):
        AuthorizationAttestation(authorization_ref="ticket-123", authorized_by="security-owner",
            valid_until=datetime.now(UTC) - timedelta(days=1), confirm_authority=True)
