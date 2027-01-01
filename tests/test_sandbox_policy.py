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
        "--init", "--shm-size=16m", "--ipc=private", "--cgroupns=private", "nofile=1024:1024", "core=0:0",
    ):
        assert required in joined
    assert "--uts=host" not in joined  # Docker defaults to a private UTS namespace.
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


def test_runtime_owned_container_names_and_no_implicit_image_pull():
    argv = build_docker_argv(
        image=IMAGE, command=("scanner",), container_name="zyron-job-123"
    )
    assert "--pull=never" in argv
    assert "--security-opt=apparmor=docker-default" in argv
    assert "--oom-kill-disable=false" in argv
    assert "--restart=no" in argv
    with pytest.raises(SandboxPolicyError):
        build_docker_argv(image=IMAGE, command=("scanner",), container_name="database")


@pytest.mark.parametrize("limits", [
    SandboxLimits(memory_bytes=True),
    SandboxLimits(pids=True),
    SandboxLimits(wall_timeout_seconds=1.5),
    SandboxLimits(cpu_count=float("nan")),
    SandboxLimits(cpu_count=float("inf")),
])
def test_resource_limits_reject_bool_fractional_and_non_finite_values(limits):
    with pytest.raises(SandboxPolicyError):
        limits.validate()


@pytest.mark.parametrize("command", [
    (),
    ("",),
    ("x" * 4097,),
    tuple("x" for _ in range(129)),
])
def test_command_bounds_are_enforced(command):
    with pytest.raises(SandboxPolicyError):
        build_docker_argv(image=IMAGE, command=command)


def test_workspace_mounts_are_explicit_and_read_only():
    from pathlib import Path
    import tempfile

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        workspace = root / "workspace"
        output = root / "output"
        workspace.mkdir()
        output.mkdir()
        argv = build_docker_argv(
            image=IMAGE, command=("scanner",), container_name="zyron-job-1",
            workspace_path=workspace, output_path=output,
        )
    joined = " ".join(argv)
    assert "dst=/workspace,readonly" in joined
    assert "dst=/output" in joined
    assert "--network=none" in argv
