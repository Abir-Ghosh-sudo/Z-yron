# Regression test added in PR #34.
from zyron_api.projects.models import ProjectCreate, ProjectKind


def test_project_name_whitespace_is_collapsed() -> None:
    project = ProjectCreate(
        name="  Internal   API   ",
        kind=ProjectKind.API,
    )

    assert project.name == "Internal API"
