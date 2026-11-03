import argparse
import logging
import os
import sys
from pathlib import Path

import httpx
from pydantic import TypeAdapter

from patchpal.agents.llm import Backend, create_llm
from patchpal.fix import apply_fix
from patchpal.github import branch_name, open_pull_request, push_branch
from patchpal.models import Dependency, Finding, canonical_name
from patchpal.pipeline import scan
from patchpal.pull_request import pull_request_body, pull_request_title
from patchpal.report import markdown_report
from patchpal.sandbox import DEFAULT_IMAGES, SandboxRun, default_test_command, run_tests
from patchpal.versions import is_major_upgrade, version_fixing_all


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    llm = None if args.no_llm else create_llm()
    logging.info("LLM: %s", "on" if llm else "off (rule-based explanations)")
    return args.handler(args, llm)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patchpal", description="Find, explain and fix vulnerable dependencies."
    )
    commands = parser.add_subparsers(required=True)

    scan_parser = commands.add_parser("scan", help="find and prioritize vulnerable dependencies")
    scan_parser.add_argument("path", type=Path)
    scan_parser.add_argument("--output", type=Path, default=Path("patchpal-report.md"))
    scan_parser.add_argument("--json", type=Path, help="also save findings as JSON")
    scan_parser.add_argument("--no-llm", action="store_true")
    scan_parser.set_defaults(handler=run_scan)

    fix_parser = commands.add_parser("fix", help="upgrade one package, test it, open a PR")
    fix_parser.add_argument("path", type=Path)
    fix_parser.add_argument("package")
    fix_parser.add_argument("--test-command", help="command to run tests inside the sandbox")
    fix_parser.add_argument("--image", help="docker image for the sandbox")
    fix_parser.add_argument("--skip-tests", action="store_true")
    fix_parser.add_argument("--allow-major", action="store_true")
    fix_parser.add_argument("--open-pr", action="store_true")
    fix_parser.add_argument("--no-llm", action="store_true")
    fix_parser.set_defaults(handler=run_fix)
    return parser


def scan_repo(path: Path, llm: Backend | None) -> list[Finding]:
    with httpx.Client(timeout=30) as client:
        return scan(path, client, llm)


def run_scan(args: argparse.Namespace, llm: Backend | None) -> int:
    findings = scan_repo(args.path, llm)
    args.output.write_text(markdown_report(args.path.resolve().name, findings))
    print(f"Report saved to {args.output}")
    if args.json:
        args.json.write_bytes(TypeAdapter(list[Finding]).dump_json(findings, indent=2))
        print(f"JSON saved to {args.json}")
    return 0


def run_fix(args: argparse.Namespace, llm: Backend | None) -> int:
    findings = [
        finding
        for finding in scan_repo(args.path, llm)
        if canonical_name(finding.dependency.name) == canonical_name(args.package)
    ]
    if not findings:
        print(f"No known vulnerabilities for {args.package}.")
        return 0
    old_version = findings[0].dependency.version
    new_version = version_fixing_all(findings)
    if new_version is None:
        return needs_human("no fixed version is published yet")
    if is_major_upgrade(old_version, new_version) and not args.allow_major:
        return needs_human(f"the fix {new_version} is a new major version; use --allow-major")

    for dependency in unique_dependencies(findings):
        apply_fix(args.path, dependency, new_version)
    print(f"Upgraded {args.package} {old_version} -> {new_version}")
    still_open = [finding.advisory.id for finding in findings if not finding.fix_version]
    if still_open:
        print(f"Warning: no fix exists yet for {', '.join(still_open)}")

    tests = test_in_sandbox(args, findings[0].dependency)
    if not tests.passed:
        print(tests.log)
        return needs_human("tests fail after the upgrade; changes are left for review")
    if args.open_pr:
        return create_pull_request(args, findings, old_version, new_version, tests)
    print("Done. Review the change with `git diff`.")
    return 0


def unique_dependencies(findings: list[Finding]) -> list[Dependency]:
    by_manifest = {finding.dependency.manifest: finding.dependency for finding in findings}
    return list(by_manifest.values())


def test_in_sandbox(args: argparse.Namespace, dependency: Dependency) -> SandboxRun:
    if args.skip_tests:
        return SandboxRun(passed=True, log="skipped")
    image = args.image or DEFAULT_IMAGES[dependency.ecosystem]
    command = args.test_command or default_test_command(dependency.manifest)
    print(f"Running tests in sandbox ({image}): {command}")
    return run_tests(args.path, image, command)


def create_pull_request(
    args: argparse.Namespace,
    findings: list[Finding],
    old_version: str,
    new_version: str,
    tests: SandboxRun,
) -> int:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        return needs_human("set GITHUB_TOKEN to open a pull request")
    branch = branch_name(args.package, new_version)
    title = pull_request_title(args.package, new_version)
    push_branch(args.path, branch, title)
    body = pull_request_body(findings, old_version, new_version, tests)
    print(f"Pull request opened: {open_pull_request(args.path, branch, title, body, token)}")
    return 0


def needs_human(reason: str) -> int:
    print(f"needs_human: {reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
