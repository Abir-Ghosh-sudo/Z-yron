import pytest
from zyron_api.sandbox.policy import SandboxLimits, SandboxPolicyError
from zyron_api.sandbox.hardening import (
    validate_environment, validate_labels, validate_mounts, validate_published_ports,
    validate_network_overrides, validate_seccomp_profile, validate_capabilities,
    validate_tmpfs_options, validate_ulimits, validate_command, validate_image_reference,
    validate_resource_profile, validate_timeout, validate_output_limit,
    validate_workspace_path, validate_artifact, validate_archive_member,
    RuntimeMetadata, validate_termination_grace, validate_runtime_request,
)
IMAGE="registry.example/scanner@sha256:"+"a"*64

def test_environment_is_explicitly_allowlisted():
    assert validate_environment({"LANG":"C"},allowed=frozenset({"LANG"}))=={"LANG":"C"}
    with pytest.raises(SandboxPolicyError):
        validate_environment({"SECRET":"x"},allowed=frozenset())

def test_labels_reject_reserved_namespaces():
    assert validate_labels({"zyron.job":"123"})=={"zyron.job":"123"}
    with pytest.raises(SandboxPolicyError):
        validate_labels({"com.docker.foo":"bar"})

@pytest.mark.parametrize("call,args",[
    (validate_mounts,([{"source":"/host","target":"/mnt"}],)),
    (validate_published_ports,([8080],)),
])
def test_host_mounts_and_published_ports_are_forbidden(call,args):
    with pytest.raises(SandboxPolicyError):
        call(*args)

def test_network_overrides_are_forbidden():
    with pytest.raises(SandboxPolicyError):
        validate_network_overrides(dns=("1.1.1.1",))

def test_seccomp_requires_default_deny_and_explicit_allow():
    validate_seccomp_profile({"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"action":"SCMP_ACT_ALLOW","names":["read"]}]})
    with pytest.raises(SandboxPolicyError):
        validate_seccomp_profile({"defaultAction":"SCMP_ACT_ALLOW","syscalls":[]})

def test_capabilities_must_all_be_dropped():
    validate_capabilities(drop=("ALL",))
    with pytest.raises(SandboxPolicyError):
        validate_capabilities(drop=(),add=("NET_ADMIN",))

def test_tmpfs_and_ulimits_are_bounded():
    validate_tmpfs_options("rw,noexec,nosuid,nodev,size=65536")
    validate_ulimits({"nofile":(1024,1024),"core":(0,0)})
    with pytest.raises(SandboxPolicyError):
        validate_tmpfs_options("rw,size=999999999999")

def test_command_is_argv_and_image_is_digest_pinned():
    assert validate_command(("scanner","--safe"))==("scanner","--safe")
    assert validate_image_reference(IMAGE)==IMAGE
    with pytest.raises(SandboxPolicyError):
        validate_command(("scanner\x00bad",))
    with pytest.raises(SandboxPolicyError):
        validate_image_reference("scanner:latest")

def test_resource_timeout_and_output_limits():
    assert validate_resource_profile(SandboxLimits())
    assert validate_timeout(60)==60
    assert validate_output_limit(1024)==1024
    with pytest.raises(SandboxPolicyError):
        validate_timeout(True)
    with pytest.raises(SandboxPolicyError):
        validate_output_limit(0)

def test_workspace_and_archive_paths_reject_traversal():
    assert validate_workspace_path("src/main.py")=="src/main.py"
    with pytest.raises(SandboxPolicyError):
        validate_workspace_path("../secrets")
    with pytest.raises(SandboxPolicyError):
        validate_archive_member("/etc/passwd")

def test_artifact_and_runtime_metadata_validation():
    assert validate_artifact("report.json","b"*64,100)[2]==100
    RuntimeMetadata("abcdef123456",IMAGE,1,100).validate()
    with pytest.raises(SandboxPolicyError):
        validate_artifact("../x","b"*64,1)
    with pytest.raises(SandboxPolicyError):
        validate_termination_grace(11)

def test_complete_request_validation_fails_closed():
    result=validate_runtime_request(image=IMAGE,command=("scanner",),limits=SandboxLimits())
    assert result[0]==IMAGE and result[1]==("scanner",)
    with pytest.raises(SandboxPolicyError):
        validate_runtime_request(image=IMAGE,command=("scanner",),limits=SandboxLimits(),mounts=({"source":"/","target":"/host"},))
