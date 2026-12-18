"""Run every rule against its fixtures and report TP/FP/TN/FN per rule.

Usage: ``python -m detection_lab.harness`` from the project root
(with ``PYTHONPATH=src``). Exit code is non-zero if any rule is invalid
or any fixture case is misclassified, so it can gate CI.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path

from .sigma import evaluate, load_rule, validate_rule
from .yara_lite import evaluate_yara, load_yara_rule, validate_yara_rule

ROOT = Path(__file__).resolve().parents[2]


@dataclass
class RuleResult:
    rule_id: str
    title: str
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def accuracy(self) -> float:
        return (self.tp + self.tn) / self.total if self.total else 0.0


def _score(result: RuleResult, label: str, matched: bool) -> None:
    if label == "positive" and matched:
        result.tp += 1
    elif label == "positive":
        result.fn += 1
    elif matched:
        result.fp += 1
    else:
        result.tn += 1


def run_harness(root: Path = ROOT) -> tuple[list[RuleResult], list[str]]:
    """Validate all rules and score them. Returns (results, errors)."""
    errors: list[str] = []
    results: dict[str, RuleResult] = {}

    sigma_rules = {}
    for path in sorted((root / "rules" / "sigma").glob("*.yml")):
        rule = load_rule(path)
        for error in validate_rule(rule):
            errors.append(f"{path.name}: {error}")
        if rule.rule_id in sigma_rules:
            errors.append(f"duplicate rule id: {rule.rule_id}")
        sigma_rules[rule.rule_id] = rule
        results[rule.rule_id] = RuleResult(rule.rule_id, rule.title)

    cases = json.loads((root / "fixtures" / "sigma_cases.json").read_text(encoding="utf-8"))
    for case in cases:
        rule = sigma_rules.get(case["rule_id"])
        if rule is None:
            errors.append(f"fixture references unknown rule {case['rule_id']}")
            continue
        _score(results[rule.rule_id], case["label"], evaluate(rule, case["event"]))

    yara_rules = {}
    for path in sorted((root / "rules" / "yara").glob("*.yar")):
        rule = load_yara_rule(path)
        for error in validate_yara_rule(rule):
            errors.append(f"{path.name}: {error}")
        if rule.name in yara_rules:
            previous = Path(yara_rules[rule.name].path).name
            errors.append(
                f"duplicate YARA rule name {rule.name!r}: "
                f"{previous} and {path.name}"
            )
            continue
        yara_rules[rule.name] = rule
        results[rule.name] = RuleResult(rule.name, rule.meta.get("description", ""))

    samples = json.loads((root / "fixtures" / "yara_samples.json").read_text(encoding="utf-8"))
    for sample in samples:
        rule = yara_rules.get(sample["rule"])
        if rule is None:
            errors.append(f"fixture references unknown YARA rule {sample['rule']}")
            continue
        _score(results[rule.name], sample["label"], evaluate_yara(rule, sample["text"]))

    return sorted(results.values(), key=lambda r: r.rule_id), errors


def render_table(results: list[RuleResult]) -> str:
    lines = [
        "| Rule | TP | FP | TN | FN | Cases | Accuracy |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(
            f"| {r.rule_id} | {r.tp} | {r.fp} | {r.tn} | {r.fn} | "
            f"{r.total} | {r.accuracy:.0%} |")
    total = RuleResult("TOTAL", "",
                       sum(r.tp for r in results), sum(r.fp for r in results),
                       sum(r.tn for r in results), sum(r.fn for r in results))
    lines.append(
        f"| **TOTAL** | **{total.tp}** | **{total.fp}** | **{total.tn}** | "
        f"**{total.fn}** | **{total.total}** | **{total.accuracy:.0%}** |")
    return "\n".join(lines)


def main() -> int:
    results, errors = run_harness()
    for error in errors:
        print(f"VALIDATION ERROR: {error}")
    print(render_table(results))
    misclassified = sum(r.fp + r.fn for r in results)
    print(f"\nrules: {len(results)}  cases: {sum(r.total for r in results)}  "
          f"misclassified: {misclassified}  validation errors: {len(errors)}")
    return 1 if errors or misclassified else 0


if __name__ == "__main__":
    sys.exit(main())
