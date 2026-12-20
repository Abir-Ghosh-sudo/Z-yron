import pytest

from zyron_api.sandbox.policy import (
    SandboxLimits,
    SandboxPolicyError,
    build_docker_argv,
)

IMAGE = "registry.example/scanner@sha256:" + "a" * 64


def test_docker_argv_enforces_isolation_and_resource_limits():
    argv = build_docker_argv(image=IMAGE, command=("scanner", "--version"))
    joined = " ".join(argv)
    for required in (
        "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true", "--pids-limit 128",
        "--memory-swap 536870912", "--user 65532:65532",
        "--init", "--shm-size=16m", "nofile=1024:1024", "core=0:0",
    ):
        assert required in joined
    assert "/var/run/docker.sock" not in joined


@pytest.mark.parametrize("image", [
    "latest", "registry.example/scanner:latest",
    "registry.example/scanner@sha256:" + "A" * 64,
])
def test_mutable_or_invalid_images_are_rejected(image):
    with pytest.raises(SandboxPolicyError):
        build_docker_argv(image=image, command=("scanner",))


def test_command_is_passed_as_argv_without_shell_interpretation():
    argv = build_docker_argv(
        image=IMAGE, command=("scanner", "arg with spaces", "; touch /tmp/pwned")
    )
    assert argv[-2:] == ("arg with spaces", "; touch /tmp/pwned")
    assert "sh" not in argv


def test_invalid_resource_limits_fail_closed():
    with pytest.raises(SandboxPolicyError):
        build_docker_argv(
            image=IMAGE, command=("scanner",),
            limits=SandboxLimits(memory_bytes=8 * 1024**3),
        )


def test_invalid_container_name_is_rejected():
    with pytest.raises(SandboxPolicyError):
        build_docker_argv(
            image=IMAGE, command=("scanner",), container_name="../escape"
        )
