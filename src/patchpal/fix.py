import re
import subprocess
from pathlib import Path

from patchpal.models import Dependency


def apply_fix(repo: Path, dependency: Dependency, version: str) -> None:
    manifest = repo / dependency.manifest
    if manifest.name == "uv.lock":
        run(["uv", "lock", "--upgrade-package", f"{dependency.name}=={version}"], manifest.parent)
    elif manifest.name == "package-lock.json":
        install = ["npm", "install", f"{dependency.name}@{version}"]
        run([*install, "--package-lock-only", "--ignore-scripts"], manifest.parent)
    else:
        update_requirements(manifest, dependency.name, version)


def update_requirements(path: Path, package: str, version: str) -> None:
    pattern = re.compile(
        r"^(" + re.escape(package) + r"(?:\[[^\]]*\])?\s*==\s*)[^\s;#]+",
        re.IGNORECASE | re.MULTILINE,
    )
    path.write_text(pattern.sub(lambda match: match.group(1) + version, path.read_text()))


def run(command: list[str], folder: Path) -> None:
    subprocess.run(command, cwd=folder, check=True, capture_output=True, text=True)
