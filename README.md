# Detection Rules Lab

Hand-written Sigma-style and YARA detection rules, each shipped with
positive **and negative** test fixtures and a harness that scores every rule
(true/false positives and negatives) so rule quality is measured, not
asserted. Python 3 standard library only.

**Author:** Mohamed Sabry Hamdan — SOC Analyst L1 candidate, Egypt.

## Evidence

Screenshots and video recorded from a real terminal running the real
tools, 15 Dec 2026. Full literal outputs and install commands:
[EVIDENCE.md](EVIDENCE.md). Video: [demo.mp4](docs/evidence/demo.mp4).

Real YARA 4.5.0 scanning the 12 sample files in `samples/` — all 6
positives matched, none of the 6 negatives did:

![Real YARA 4.5.0 scan](docs/evidence/yara-real.png)

Real sigma-cli 4.2.0 validating the 7 Sigma rules on 15 Dec 2026 —
0 errors, 0 issues in that run. A 17 Dec 2026 re-run reported 0 errors,
0 condition errors and 3 `SpecificInsteadOfGenericLogsourceIssue`
warnings; see EVIDENCE.md for both dated results:

![Real sigma-cli check](docs/evidence/sigma-real.png)

![Recorded terminal demo](docs/evidence/demo.gif)

Harness scoring (10 rules x 43 labelled cases) and the unit tests
(screenshot predates the 16 Dec 2026 revision):

![Harness and tests](docs/evidence/harness-tests.png)

## Problem

Detection rules are usually published without evidence: no test cases, no
false-positive discussion, no way to know if an edit broke them. This lab
treats rules like code — versioned, validated, and regression-tested against
labelled fixtures on every run.

## Contents

**Sigma-style rules** (`rules/sigma/`, 7 rules):

| ID | Rule | Level | MITRE ATT&CK |
|---|---|---|---|
| drl-001 | Failed logon to administrative account | medium | T1110.001 |
| drl-002 | PowerShell encoded command | high | T1059.001, T1027 |
| drl-003 | Rundll32 without DLL argument | high | T1218.011 |
| drl-004 | Service created from Temp directory | high | T1543.003 |
| drl-005 | Candidate credential access: LSASS access with 0x1010 GrantedAccess (heuristic) | high | T1003.001 |
| drl-006 | Scheduled task via schtasks /create | medium | T1053.005 |
| drl-007 | Interactive shell via sudo | medium | T1548.003 |

drl-005 is a candidate credential-access signal, not proof of credential
dumping: it matches only the exact `GrantedAccess` mask `0x1010`
(`PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`) against `lsass.exe`, and
legitimate security, backup, monitoring and debugging tools can match.
Other masks seen in credential-access activity (`0x1410`, `0x1038`,
`0x1fffff`) are not covered — negative fixtures pin that behaviour.
Rule levels are manually configured triage priorities, not computed risk
scores.

**YARA rules** (`rules/yara/`, 3 rules): PHP webshell (`eval` +
`base64_decode` + `$_REQUEST`, T1505.003), credential-dumping tool strings
(T1003.001), generic ransom note (T1486).

**Harness** (`src/detection_lab/`): a minimal Sigma-subset parser/evaluator
(field modifiers `|contains`/`|endswith`/`|startswith`, `selection` and
`selection and not filter` conditions), a minimal YARA string-rule
simulator (`all/any/N of them`), structural validation (required fields,
valid levels, MITRE tags, unique Sigma IDs and YARA rule names, duplicate YAML
mapping-key rejection, and explicit rejection of unsupported YAML anchors,
aliases, tags, flow collections, and block scalars), and per-rule
TP/FP/TN/FN scoring.
Exit code is non-zero on any validation error or misclassified fixture, so
it can gate CI.

## How to run

```bash
PYTHONPATH=src python3 -m detection_lab.harness
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Results (actual run, see EVIDENCE.md)

43 labelled fixture cases (31 Sigma-style events + 12 YARA samples;
2 positive + 2 negative per rule, plus 3 extra drl-005 negatives for the
uncovered access masks `0x1410`/`0x1038`/`0x1fffff`):

```text
| Rule | TP | FP | TN | FN | Cases | Accuracy |
|---|---:|---:|---:|---:|---:|---:|
| drl-001 … drl-004, drl-006, drl-007 | 2 each | 0 | 2 each | 0 | 4 each | 100% |
| drl-005 | 2 | 0 | 5 | 0 | 7 | 100% |
| 3 YARA rules | 2 each | 0 | 2 each | 0 | 4 each | 100% |
| TOTAL | 20 | 0 | 23 | 0 | 43 | 100% |
```

10 unit tests pass. 100% here means "matches its own fixtures" — the fixtures
are small and hand-written, so this is a regression baseline, not a
real-world detection rate.

## Honest limits

- The built-in Sigma evaluator is a teaching subset; the rules themselves
  pass real sigma-cli 4.2.0 `sigma check` with 0 errors (the latest
  17 Dec 2026 re-run also reported 3 logsource issues — see Evidence)
  but have not been converted to a SIEM backend query.
- The built-in YARA simulator does case-insensitive substring matching of
  plain strings only — no hex strings, regexes, modules or modifiers. The
  rules were additionally verified with the real YARA 4.5.0 engine over
  `samples/` (6/6 positives matched, 0/6 negatives — see Evidence).
- Fixtures are synthetic and small (4 cases/rule). They catch regressions
  and document intent; they do not measure production false-positive rates.
- Rules are defensive detections only; no offensive tooling is included.

## License

MIT — see [LICENSE](LICENSE).
