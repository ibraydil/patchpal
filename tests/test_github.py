import subprocess

import pytest
import respx

from patchpal.github import API_URL, branch_name, open_pull_request, repository_name


def test_branch_name():
    assert branch_name("pyyaml", "5.4") == "patchpal/pyyaml-5.4"


@pytest.mark.parametrize(
    "remote",
    [
        "https://github.com/octo/demo.git",
        "git@github.com:octo/demo.git",
        "https://github.com/octo/demo",
    ],
)
def test_repository_name(remote):
    assert repository_name(remote) == "octo/demo"


def test_rejects_non_github_remote():
    with pytest.raises(ValueError):
        repository_name("https://gitlab.com/octo/demo.git")


@respx.mock
def test_opens_pull_request_against_default_branch(tmp_path):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/octo/demo.git"],
        cwd=tmp_path,
        check=True,
    )
    respx.get(f"{API_URL}/repos/octo/demo").respond(json={"default_branch": "main"})
    create = respx.post(f"{API_URL}/repos/octo/demo/pulls").respond(
        json={"html_url": "https://github.com/octo/demo/pull/1"}
    )

    url = open_pull_request(tmp_path, "patchpal/pyyaml-5.4", "title", "body", "token")

    assert url == "https://github.com/octo/demo/pull/1"
    request = create.calls.last.request
    assert request.headers["Authorization"] == "Bearer token"
    assert b'"base":"main"' in request.content
