# Regression test added in PR #35.
import pytest
from pydantic import ValidationError

from zyron_api.projects.models import ProjectCreate, ProjectKind


def test_project_rejects_http_repository_url() -> None:
    with pytest.raises(ValidationError):
        ProjectCreate(
            name="Internal API",
            kind=ProjectKind.GITHUB,
            repository_url="http://github.com/example/repo",
        )
