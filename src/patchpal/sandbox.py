import subprocess
from pathlib import Path

from pydantic import BaseModel

TEN_MINUTES = 600
DEFAULT_IMAGES = {"PyPI": "python:3.12-slim", "npm": "node:22-slim"}
MAX_LOG_CHARS = 5000


class SandboxRun(BaseModel):
    passed: bool
    log: str


def default_test_command(manifest: str) -> str:
    if manifest.endswith("package-lock.json"):
        return "npm ci --ignore-scripts && npm test"
    if manifest.endswith("uv.lock"):
        return "pip install -q uv && uv run --frozen pytest -q"
    return f"pip install -q -r {manifest} pytest && python -m pytest -q"


def docker_command(repo: Path, image: str, test_command: str) -> list[str]:
    return [
        "docker",
        "run",
        "--rm",
        "--cpus",
        "1",
        "--memory",
        "2g",
        "--pids-limit",
        "512",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--volume",
        f"{repo.resolve()}:/repo:ro",
        "--workdir",
        "/work",
        image,
        "sh",
        "-c",
        f"cp -r /repo/. /work && {test_command}",
    ]


def run_tests(repo: Path, image: str, test_command: str, timeout: int = TEN_MINUTES) -> SandboxRun:
    try:
        result = subprocess.run(
            docker_command(repo, image, test_command),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return SandboxRun(passed=False, log=f"Tests timed out after {timeout} seconds")
    log = (result.stdout + result.stderr)[-MAX_LOG_CHARS:]
    return SandboxRun(passed=result.returncode == 0, log=log)
