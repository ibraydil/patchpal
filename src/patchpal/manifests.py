import json
import re
import tomllib
from pathlib import Path

from patchpal.files import relative, walk_files
from patchpal.models import Dependency, canonical_name

PINNED_REQUIREMENT = re.compile(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)")


def find_dependencies(repo: Path) -> list[Dependency]:
    dependencies = []
    for path in walk_files(repo):
        manifest = relative(path, repo)
        if is_requirements_file(path):
            dependencies += read_requirements(path, manifest)
        elif path.name == "uv.lock":
            dependencies += read_uv_lock(path, manifest)
        elif path.name == "package-lock.json":
            dependencies += read_package_lock(path, manifest)
    return dependencies


def is_requirements_file(path: Path) -> bool:
    return path.name.startswith("requirements") and path.suffix == ".txt"


def read_requirements(path: Path, manifest: str) -> list[Dependency]:
    dev_only = "dev" in path.name or "test" in path.name
    dependencies = []
    for line in path.read_text().splitlines():
        match = PINNED_REQUIREMENT.match(line.strip())
        if match:
            name, version = match.groups()
            dependencies.append(
                Dependency(
                    name=canonical_name(name),
                    version=version,
                    ecosystem="PyPI",
                    manifest=manifest,
                    dev_only=dev_only,
                )
            )
    return dependencies


def read_uv_lock(path: Path, manifest: str) -> list[Dependency]:
    lock = tomllib.loads(path.read_text())
    dev_names = read_dev_group_names(path.parent / "pyproject.toml")
    dependencies = []
    for package in lock.get("package", []):
        source = package.get("source", {})
        if "editable" in source or "virtual" in source:
            continue
        dependencies.append(
            Dependency(
                name=canonical_name(package["name"]),
                version=package["version"],
                ecosystem="PyPI",
                manifest=manifest,
                dev_only=canonical_name(package["name"]) in dev_names,
            )
        )
    return dependencies


def read_dev_group_names(pyproject_path: Path) -> set[str]:
    if not pyproject_path.exists():
        return set()
    pyproject = tomllib.loads(pyproject_path.read_text())
    requirements = []
    for group in pyproject.get("dependency-groups", {}).values():
        requirements += [item for item in group if isinstance(item, str)]
    requirements += pyproject.get("tool", {}).get("uv", {}).get("dev-dependencies", [])
    return {requirement_name(item) for item in requirements}


def requirement_name(requirement: str) -> str:
    return canonical_name(re.split(r"[\s<>=!~;\[]", requirement, maxsplit=1)[0])


def read_package_lock(path: Path, manifest: str) -> list[Dependency]:
    lock = json.loads(path.read_text())
    dependencies = []
    for location, package in lock.get("packages", {}).items():
        if not location or package.get("link") or "version" not in package:
            continue
        dependencies.append(
            Dependency(
                name=location.split("node_modules/")[-1],
                version=package["version"],
                ecosystem="npm",
                manifest=manifest,
                dev_only=package.get("dev", False),
            )
        )
    return dependencies
