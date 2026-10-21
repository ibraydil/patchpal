import subprocess

from patchpal.fix import apply_fix
from patchpal.models import Dependency
from patchpal.sandbox import default_test_command, docker_command, run_tests


def test_updates_only_the_target_requirement(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("PyYAML==5.3  # config\npyyaml-include==1.0\nrequests[socks]==2.0\n")
    dependency = Dependency(
        name="pyyaml", version="5.3", ecosystem="PyPI", manifest="requirements.txt"
    )

    apply_fix(tmp_path, dependency, "5.4")

    assert requirements.read_text() == (
        "PyYAML==5.4  # config\npyyaml-include==1.0\nrequests[socks]==2.0\n"
    )


def test_uv_lock_fix_calls_uv(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr("patchpal.fix.run", lambda command, folder: calls.append(command))
    dependency = Dependency(name="jinja2", version="2.10", ecosystem="PyPI", manifest="uv.lock")

    apply_fix(tmp_path, dependency, "2.11.3")

    assert calls == [["uv", "lock", "--upgrade-package", "jinja2==2.11.3"]]


def test_sandbox_has_limits_and_no_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "secret-token")

    command = docker_command(tmp_path, "python:3.12-slim", "pytest")

    assert "secret-token" not in " ".join(command)
    assert "--env" not in command and "-e" not in command
    assert command[command.index("--memory") + 1] == "2g"
    assert "--cap-drop" in command
    assert f"{tmp_path}:/repo:ro" in command


def test_sandbox_timeout_fails_tests(tmp_path, monkeypatch):
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd="docker", timeout=1)

    monkeypatch.setattr(subprocess, "run", slow)

    result = run_tests(tmp_path, "python:3.12-slim", "pytest", timeout=1)

    assert not result.passed
    assert "timed out" in result.log


def test_default_test_command_follows_the_manifest():
    assert "-r api/requirements.txt" in default_test_command("api/requirements.txt")
    assert "uv run" in default_test_command("uv.lock")
    assert "npm test" in default_test_command("web/package-lock.json")
