# Evidence — detection-rules-lab

Literal command outputs from the local verification run on 15 Dec 2026 (Python 3.12.3, stdlib only). Synthetic sample data only; no live or production validation is claimed.

## Unit tests

Command: `PYTHONPATH=src python3 -m unittest discover -s tests -v`

```text
test_all_rules_valid_and_all_cases_classified (test_detection_lab.HarnessTests.test_all_rules_valid_and_all_cases_classified) ... ok
test_evaluate_modifiers_case_insensitive (test_detection_lab.SigmaTests.test_evaluate_modifiers_case_insensitive) ... ok
test_filter_condition (test_detection_lab.SigmaTests.test_filter_condition) ... ok
test_invalid_level_and_missing_mitre_flagged (test_detection_lab.SigmaTests.test_invalid_level_and_missing_mitre_flagged) ... ok
test_valid_rule_passes (test_detection_lab.SigmaTests.test_valid_rule_passes) ... ok
test_conditions (test_detection_lab.YaraTests.test_conditions) ... ok
test_validation (test_detection_lab.YaraTests.test_validation) ... ok

----------------------------------------------------------------------
Ran 7 tests in 0.002s

OK
```

## Harness scoring (all rules vs fixtures)

Command: `PYTHONPATH=src python3 -m detection_lab.harness`

```text
| Rule | TP | FP | TN | FN | Cases | Accuracy |
|---|---:|---:|---:|---:|---:|---:|
| Credential_Dumping_Tool_Strings | 2 | 0 | 2 | 0 | 4 | 100% |
| PHP_Webshell_Eval_Base64 | 2 | 0 | 2 | 0 | 4 | 100% |
| Ransom_Note_Generic | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-001 | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-002 | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-003 | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-004 | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-005 | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-006 | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-007 | 2 | 0 | 2 | 0 | 4 | 100% |
| **TOTAL** | **20** | **0** | **20** | **0** | **40** | **100%** |

rules: 10  cases: 40  misclassified: 0  validation errors: 0
```
