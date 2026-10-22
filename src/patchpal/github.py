import re
import subprocess
from pathlib import Path

import httpx

API_URL = "https://api.github.com"
REMOTE_PATTERN = re.compile(r"github\.com[:/]([^/]+/[^/]+?)(?:\.git)?$")


def branch_name(package: str, version: str) -> str:
    return f"patchpal/{package}-{version}"


def repository_name(remote_url: str) -> str:
    match = REMOTE_PATTERN.search(remote_url.strip())
    if not match:
        raise ValueError(f"Not a GitHub remote: {remote_url}")
    return match.group(1)


def push_branch(repo: Path, branch: str, message: str) -> None:
    git(repo, "checkout", "-b", branch)
    git(repo, "commit", "-am", message)
    git(repo, "push", "origin", branch)


def open_pull_request(repo: Path, branch: str, title: str, body: str, token: str) -> str:
    name = repository_name(git(repo, "remote", "get-url", "origin"))
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    with httpx.Client(base_url=API_URL, headers=headers, timeout=30) as client:
        default_branch = client.get(f"/repos/{name}").raise_for_status().json()["default_branch"]
        pull = {"title": title, "body": body, "head": branch, "base": default_branch}
        response = client.post(f"/repos/{name}/pulls", json=pull).raise_for_status()
    return response.json()["html_url"]


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)
    return result.stdout.strip()
