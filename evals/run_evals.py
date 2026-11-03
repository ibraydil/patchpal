import argparse
import json
from pathlib import Path

from patchpal.agents.llm import Backend, create_llm
from patchpal.models import Advisory, Dependency, Enrichment, Finding
from patchpal.pipeline import analyze

CASES_FOLDER = Path(__file__).parent / "cases"
RESULTS_FOLDER = Path(__file__).parent
CHECKS = ["reachability", "priority", "fix_version", "verdict"]
REQUIRED_ACCURACY = {"reachability": 1.0, "fix_version": 1.0}


def load_case(folder: Path) -> tuple[Finding, dict]:
    case = json.loads((folder / "case.json").read_text())
    finding = Finding(
        dependency=Dependency(**case["dependency"]),
        advisory=Advisory(**case["advisory"]),
        enrichment=Enrichment(**case["enrichment"]),
    )
    return finding, case["expected"]


def run_case(folder: Path, llm: Backend | None) -> dict:
    finding, expected = load_case(folder)
    symbols = None if llm else expected["symbols"]
    analyze(folder / "repo", finding, llm, symbols)
    actual = {
        "reachability": finding.reachability,
        "priority": finding.assessment.priority,
        "fix_version": finding.fix_version,
        "verdict": finding.verdict,
    }
    return {
        "case": folder.name,
        "expected": expected,
        "actual": actual,
        "llm_explanation_rejected": llm is not None and finding.explained_by == "rules",
    }


def accuracy(results: list[dict], check: str) -> float:
    correct = sum(r["expected"][check] == r["actual"][check] for r in results)
    return correct / len(results)


def relevant_precision_recall(results: list[dict]) -> tuple[float, float]:
    pairs = [(r["expected"]["verdict"], r["actual"]["verdict"]) for r in results]
    true_positive = sum(e == a == "relevant" for e, a in pairs)
    predicted = sum(a == "relevant" for _, a in pairs)
    actual = sum(e == "relevant" for e, _ in pairs)
    return true_positive / max(predicted, 1), true_positive / max(actual, 1)


def results_markdown(results: list[dict], mode: str) -> str:
    precision, recall = relevant_precision_recall(results)
    rejected = sum(r["llm_explanation_rejected"] for r in results)
    lines = [
        "# Eval results",
        "",
        f"Mode: **{mode}** · Cases: **{len(results)}**",
        "",
        "| Metric | Value |",
        "|---|---|",
        *[f"| {check} accuracy | {accuracy(results, check):.0%} |" for check in CHECKS],
        f"| triage precision (relevant) | {precision:.0%} |",
        f"| triage recall (relevant) | {recall:.0%} |",
        f"| LLM explanations not used (API error or invented facts) | {rejected} |",
        "",
        "| Case | " + " | ".join(CHECKS) + " |",
        "|---|" + "---|" * len(CHECKS),
    ]
    for result in results:
        cells = [cell(result, check) for check in CHECKS]
        lines.append(f"| {result['case']} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def cell(result: dict, check: str) -> str:
    expected, actual = result["expected"][check], result["actual"][check]
    return f"✅ {actual}" if expected == actual else f"❌ {actual} (expected {expected})"


def main() -> None:
    parser = argparse.ArgumentParser(description="Run PatchPal on labelled cases.")
    parser.add_argument(
        "--llm", action="store_true", help="use the LLM instead of labelled symbols"
    )
    args = parser.parse_args()
    llm = create_llm() if args.llm else None
    if args.llm and llm is None:
        raise SystemExit("Set ANTHROPIC_API_KEY or GEMINI_API_KEY to run the LLM eval")
    folders = sorted(path for path in CASES_FOLDER.iterdir() if path.is_dir())
    results = [run_case(folder, llm) for folder in folders]
    report = results_markdown(
        results, f"LLM ({type(llm).__name__})" if llm else "offline, labelled symbols"
    )
    results_file = RESULTS_FOLDER / ("results-llm.md" if llm else "results.md")
    results_file.write_text(report)
    print(report)
    failed = [
        check for check, needed in REQUIRED_ACCURACY.items() if accuracy(results, check) < needed
    ]
    if failed and not llm:
        raise SystemExit(f"Accuracy below the required level for: {', '.join(failed)}")


if __name__ == "__main__":
    main()
