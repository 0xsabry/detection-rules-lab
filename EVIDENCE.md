# Evidence — detection-rules-lab

Literal command outputs from the revision re-run on 16 Dec 2026 (Python
3.12.3, stdlib only). Synthetic sample data only; no live or production
validation is claimed. Screenshots/video in `docs/evidence/` were
recorded 15 Dec 2026 and predate this revision (drl-005 candidate-signal
wording, 43 fixture cases).

## Unit tests

Command: `PYTHONPATH=src python3 -m unittest discover -s tests -v`

```text
test_all_rules_valid_and_all_cases_classified (test_detection_lab.HarnessTests.test_all_rules_valid_and_all_cases_classified) ... ok
test_candidate_wording_and_stable_id (test_detection_lab.LsassRuleTests.test_candidate_wording_and_stable_id) ... ok
test_description_qualifies_heuristic_and_uncovered_masks (test_detection_lab.LsassRuleTests.test_description_qualifies_heuristic_and_uncovered_masks) ... ok
test_only_exact_0x1010_fires (test_detection_lab.LsassRuleTests.test_only_exact_0x1010_fires) ... ok
test_evaluate_modifiers_case_insensitive (test_detection_lab.SigmaTests.test_evaluate_modifiers_case_insensitive) ... ok
test_filter_condition (test_detection_lab.SigmaTests.test_filter_condition) ... ok
test_invalid_level_and_missing_mitre_flagged (test_detection_lab.SigmaTests.test_invalid_level_and_missing_mitre_flagged) ... ok
test_valid_rule_passes (test_detection_lab.SigmaTests.test_valid_rule_passes) ... ok
test_conditions (test_detection_lab.YaraTests.test_conditions) ... ok
test_validation (test_detection_lab.YaraTests.test_validation) ... ok

----------------------------------------------------------------------
Ran 10 tests in 0.005s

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
| drl-005 | 2 | 0 | 5 | 0 | 7 | 100% |
| drl-006 | 2 | 0 | 2 | 0 | 4 | 100% |
| drl-007 | 2 | 0 | 2 | 0 | 4 | 100% |
| **TOTAL** | **20** | **0** | **23** | **0** | **43** | **100%** |

rules: 10  cases: 43  misclassified: 0  validation errors: 0
```

drl-005 (candidate credential access: LSASS access with exact `0x1010`
GrantedAccess, heuristic; legitimate tools can match; `0x1410`,
`0x1038` and `0x1fffff` not covered) now has 7 cases: 2 positive and
5 negative, including one negative per uncovered mask. Totals: 10 rules,
43 cases, TP 20 / FP 0 / TN 23 / FN 0, 10 unit tests pass.

## Real-tool verification (15 Dec 2026, historical)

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
`process_access` logsource. The 16 Dec 2026 revision renamed drl-005 to
a candidate-signal title, lowered its level from critical to high, and
added a description/falsepositives note (rule `name` and UUID `id`
unchanged); sigma-cli/YARA were not re-run for that wording change.

Re-run on 17 Dec 2026 (sigma-cli 4.2.0, same 7 Sigma rules):

```bash
$ sigma check rules/sigma/
=== Summary ===
Found 0 errors, 0 condition errors and 3 issues.
No rule errors found.
No condition errors found.
```

All 3 issues are `SpecificInsteadOfGenericLogsourceIssue` (severity
high) on `powershell_encoded_command.yml`, `rundll32_without_dll.yml`
and `schtasks_create.yml`. This supersedes the 15 Dec 2026
"0 issues" result above as the current state; both dated runs are
kept here rather than rewriting the earlier record.

## Real-dataset execution — EVTX-ATTACK-SAMPLES via Zircolite (16 Dec 2026)

Zircolite 4.11.0, native Sigma YAML (pySigma, sysmon + windows-logsources
pipelines), full EVTX-ATTACK-SAMPLES corpus commit
4ceed2f4706daf601c212a8f91c113dd85349a2c (GPL-3.0, 278 files, 37,364 events).
Logs parsed only; no sample execution.

Before fixes: 81 matches, 3/7 rules. Defects found and fixed:
drl-005 GrantedAccess 0x1010 YAML-integer vs Sysmon string (quoted now);
drl-003 missing EventID: 1 (73 matches, 67 non-process-creation);
drl-001 Account -> TargetUserName.

After fixes: 18 matches, 4/7 rules — drl-006: 7, drl-003: 6, drl-005: 4,
drl-002: 1. Zero: drl-001 (1x4625 in corpus, IEUser), drl-004 (0x7045),
drl-007 (Linux rule). Attack-only corpus: match counts, not precision/recall.
