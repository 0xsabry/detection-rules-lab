"""Tests: rule validation, evaluator semantics, full harness scoring."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from detection_lab.harness import run_harness  # noqa: E402
from detection_lab.sigma import SigmaRule, evaluate, validate_rule  # noqa: E402
from detection_lab.yara_lite import YaraRule, evaluate_yara, validate_yara_rule  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def make_sigma(**overrides) -> SigmaRule:
    base = dict(
        title="Test", rule_id="t-1", level="high",
        logsource={"product": "windows"},
        selection={"Image|endswith": "powershell.exe", "CommandLine|contains": "-enc"},
        filter_={}, condition="selection", tags=["attack.t1059.001"],
    )
    base.update(overrides)
    return SigmaRule(**base)


class SigmaTests(unittest.TestCase):
    def test_valid_rule_passes(self):
        self.assertEqual(validate_rule(make_sigma()), [])

    def test_invalid_level_and_missing_mitre_flagged(self):
        errors = validate_rule(make_sigma(level="severe", tags=[]))
        self.assertTrue(any("level" in e for e in errors))
        self.assertTrue(any("MITRE" in e for e in errors))

    def test_evaluate_modifiers_case_insensitive(self):
        event = {"Image": "C:\\Windows\\PowerShell.EXE", "CommandLine": "x -ENC y"}
        self.assertTrue(evaluate(make_sigma(), event))
        self.assertFalse(evaluate(make_sigma(), {"Image": "cmd.exe",
                                                  "CommandLine": "-enc"}))

    def test_filter_condition(self):
        rule = make_sigma(
            selection={"Image|endswith": "rundll32.exe"},
            filter_={"CommandLine|contains": ".dll"},
            condition="selection and not filter")
        self.assertTrue(evaluate(rule, {"Image": "rundll32.exe",
                                        "CommandLine": "rundll32 shell32,Run"}))
        self.assertFalse(evaluate(rule, {"Image": "rundll32.exe",
                                         "CommandLine": "rundll32 printui.dll,Entry"}))


class YaraTests(unittest.TestCase):
    def make(self, condition="2 of them") -> YaraRule:
        return YaraRule(name="T", strings={"a": "alpha", "b": "bravo", "c": "charlie"},
                        condition=condition,
                        meta={"description": "d", "mitre": "T1003.001"})

    def test_conditions(self):
        self.assertTrue(evaluate_yara(self.make(), "alpha and bravo"))
        self.assertFalse(evaluate_yara(self.make(), "only alpha"))
        self.assertTrue(evaluate_yara(self.make("all of them"), "alpha bravo charlie"))
        self.assertTrue(evaluate_yara(self.make("any of them"), "charlie"))

    def test_validation(self):
        self.assertEqual(validate_yara_rule(self.make()), [])
        bad = YaraRule(name="T", strings={}, condition="whatever", meta={})
        self.assertGreaterEqual(len(validate_yara_rule(bad)), 3)


class HarnessTests(unittest.TestCase):
    def test_all_rules_valid_and_all_cases_classified(self):
        results, errors = run_harness(ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 10)  # 7 Sigma-style + 3 YARA
        self.assertEqual(sum(r.total for r in results), 40)  # 28 + 12 fixtures
        self.assertEqual(sum(r.fp + r.fn for r in results), 0)
        for result in results:
            self.assertEqual(result.accuracy, 1.0, result.rule_id)


if __name__ == "__main__":
    unittest.main()
