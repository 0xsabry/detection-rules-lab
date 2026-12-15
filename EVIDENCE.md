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

## Real-tool verification (15 Dec 2026)

Screenshots/video in `docs/evidence/` are recordings of a real terminal
(xterm on Xvfb, scrot/ffmpeg x11grab), not rendered images. Tools:
YARA 4.5.0 and sigma-cli 4.2.0, installed with
`apt-get install yara` and `pip install sigma-cli`.

```bash
$ yara --version
4.5.0
$ for r in rules/yara/*.yar; do echo "== $r"; yara "$r" samples/; done
== rules/yara/credential_dumping_strings.yar
Credential_Dumping_Tool_Strings samples//positive-credential_dumping_tool_strings-1.txt
Credential_Dumping_Tool_Strings samples//positive-credential_dumping_tool_strings-2.txt
== rules/yara/php_webshell_eval.yar
PHP_Webshell_Eval_Base64 samples//positive-php_webshell_eval_base64-2.txt
PHP_Webshell_Eval_Base64 samples//positive-php_webshell_eval_base64-1.txt
== rules/yara/ransom_note.yar
Ransom_Note_Generic samples//positive-ransom_note_generic-1.txt
Ransom_Note_Generic samples//positive-ransom_note_generic-2.txt
```
All 6 positive samples matched; none of the 6 negative samples did.

```bash
$ sigma version
4.2.0 (online pypi.org: 4.2.0)
$ sigma check rules/sigma/
=== Summary ===
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.
```
Note: the first real sigma-cli run rejected the rules (non-UUID `id`,
underscore ATT&CK tactic tags, specific instead of generic logsource).
Rule IDs are now UUIDs (short name kept in `name:`), tactic tags use the
current ATT&CK names, and the LSASS rule uses the generic
`process_access` logsource. Harness numbers unchanged: 10 rules,
40 cases, TP 20 / FP 0 / TN 20 / FN 0, 7 unit tests pass.
