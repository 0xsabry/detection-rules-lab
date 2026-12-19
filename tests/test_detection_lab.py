"""Tests: rule validation, evaluator semantics, full harness scoring."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from detection_lab.harness import run_harness  # noqa: E402
from detection_lab.sigma import SigmaRule, evaluate, load_rule, validate_rule  # noqa: E402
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
    def test_duplicate_yaml_mapping_key_is_rejected_with_line_number(self):
        rule_text = """title: Duplicate key test
id: 12345678-1234-1234-1234-123456789abc
status: test
level: high
logsource:
  product: windows
detection:
  selection:
    EventID: 4625
  selection:
    User: SYSTEM
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.yml"
            path.write_text(rule_text, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"duplicate key 'selection' at line 10"):
                load_rule(path)

    def test_same_key_in_distinct_nested_mappings_is_allowed(self):
        from detection_lab.sigma import _parse_simple_yaml

        parsed = _parse_simple_yaml("logsource:\n  product: windows\n  service: security\ndetection:\n  selection:\n    product: test\n")
        self.assertEqual(parsed["logsource"]["product"], "windows")
        self.assertEqual(parsed["detection"]["selection"]["product"], "test")

    def test_unsupported_yaml_anchors_aliases_and_tags_are_rejected(self):
        from detection_lab.sigma import _parse_simple_yaml

        for value in ("&base", "*missing", "!custom value"):
            with self.subTest(value=value):
                text = f"detection:\n  selection: {value}\n"
                with self.assertRaisesRegex(
                    ValueError, r"unsupported YAML anchor, alias, or tag at line 2"
                ):
                    _parse_simple_yaml(text)

    def test_quoted_yaml_indicator_characters_remain_plain_text(self):
        from detection_lab.sigma import _parse_simple_yaml

        parsed = _parse_simple_yaml(
            'title: "* literal text"\n'
            'description: "|"\n'
            'selection: "{literal}"\n'
        )
        self.assertEqual(parsed["title"], "* literal text")
        self.assertEqual(parsed["description"], "|")
        self.assertEqual(parsed["selection"], "{literal}")

    def test_flow_collections_are_rejected_with_line_number(self):
        from detection_lab.sigma import _parse_simple_yaml

        for value in ("{EventID: 4625}", "[4625, 4624]"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    ValueError, r"unsupported YAML flow collection at line 2"
                ):
                    _parse_simple_yaml(f"detection:\n  selection: {value}\n")

    def test_block_scalar_indicators_are_rejected_with_line_number(self):
        from detection_lab.sigma import _parse_simple_yaml

        for value in ("|", ">", "|-", ">+", "|2-", ">+2"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    ValueError, r"unsupported YAML block scalar at line 2"
                ):
                    _parse_simple_yaml(f"description: value\ndescription: {value}\n")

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
        self.assertEqual(sum(r.total for r in results), 43)  # 31 + 12 fixtures
        self.assertEqual(sum(r.fp + r.fn for r in results), 0)
        for result in results:
            self.assertEqual(result.accuracy, 1.0, result.rule_id)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "rules" / "sigma").mkdir(parents=True)
            yara_dir = root / "rules" / "yara"
            yara_dir.mkdir(parents=True)
            fixtures = root / "fixtures"
            fixtures.mkdir()
            (fixtures / "sigma_cases.json").write_text("[]", encoding="utf-8")
            (fixtures / "yara_samples.json").write_text("[]", encoding="utf-8")
            rule = '''rule DuplicateRule {
 meta:
  description = "synthetic test rule"
  mitre = "T1003.001"
 strings:
  $marker = "alpha"
 condition:
  any of them
}
'''
            (yara_dir / "first.yar").write_text(rule, encoding="utf-8")
            (yara_dir / "second.yar").write_text(
                rule.replace("alpha", "bravo"), encoding="utf-8"
            )

            _, duplicate_errors = run_harness(root)
            self.assertTrue(
                any("duplicate YARA rule name 'DuplicateRule'" in error
                    for error in duplicate_errors),
                duplicate_errors,
            )


class LsassRuleTests(unittest.TestCase):
    """drl-005 is a candidate signal, not proof of credential dumping."""

    @classmethod
    def setUpClass(cls):
        cls.rule = load_rule(ROOT / "rules" / "sigma" / "lsass_memory_access.yml")

    def test_candidate_wording_and_stable_id(self):
        self.assertEqual(self.rule.rule_id, "drl-005")
        self.assertEqual(self.rule.uuid,
                         "54bad533-b2f9-5caf-be22-d320f31dac8c")
        self.assertIn("Candidate", self.rule.title)
        self.assertIn("Heuristic", self.rule.title)
        self.assertEqual(self.rule.level, "high")

    def test_description_qualifies_heuristic_and_uncovered_masks(self):
        for text in ("Candidate credential-access signal", "0x1010",
                     "not proof of dumping", "legitimate",
                     "0x1410", "0x1038", "0x1fffff", "NOT covered"):
            self.assertIn(text, self.rule.description)

    def test_only_exact_0x1010_fires(self):
        base = {"EventID": 10, "SourceImage": "C:\\Temp\\dump.exe",
                "TargetImage": "C:\\Windows\\System32\\lsass.exe"}
        self.assertTrue(evaluate(self.rule, {**base, "GrantedAccess": "0x1010"}))
        for mask in ("0x1410", "0x1038", "0x1fffff", "0x1000"):
            self.assertFalse(
                evaluate(self.rule, {**base, "GrantedAccess": mask}), mask)


if __name__ == "__main__":
    unittest.main()
