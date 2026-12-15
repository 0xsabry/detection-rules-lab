# Detection Rules Lab

Hand-written Sigma-style and YARA detection rules, each shipped with
positive **and negative** test fixtures and a harness that scores every rule
(true/false positives and negatives) so rule quality is measured, not
asserted. Python 3 standard library only.

**Author:** Mohamed Sabry Hamdan — SOC Analyst L1 candidate, Egypt.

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
| drl-005 | LSASS access with dumping rights (0x1010) | critical | T1003.001 |
| drl-006 | Scheduled task via schtasks /create | medium | T1053.005 |
| drl-007 | Interactive shell via sudo | medium | T1548.003 |

**YARA rules** (`rules/yara/`, 3 rules): PHP webshell (`eval` +
`base64_decode` + `$_REQUEST`, T1505.003), credential-dumping tool strings
(T1003.001), generic ransom note (T1486).

**Harness** (`src/detection_lab/`): a minimal Sigma-subset parser/evaluator
(field modifiers `|contains`/`|endswith`/`|startswith`, `selection` and
`selection and not filter` conditions), a minimal YARA string-rule
simulator (`all/any/N of them`), structural validation (required fields,
valid levels, MITRE tags, unique IDs), and per-rule TP/FP/TN/FN scoring.
Exit code is non-zero on any validation error or misclassified fixture, so
it can gate CI.

## How to run

```bash
PYTHONPATH=src python3 -m detection_lab.harness
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Results (actual run, see EVIDENCE.md)

40 labelled fixture cases (28 Sigma-style events + 12 YARA samples;
2 positive + 2 negative per rule):

```text
| Rule | TP | FP | TN | FN | Cases | Accuracy |
|---|---:|---:|---:|---:|---:|---:|
| drl-001 … drl-007 | 2 each | 0 | 2 each | 0 | 4 each | 100% |
| 3 YARA rules | 2 each | 0 | 2 each | 0 | 4 each | 100% |
| TOTAL | 20 | 0 | 20 | 0 | 40 | 100% |
```

7 unit tests pass. 100% here means "matches its own fixtures" — the fixtures
are small and hand-written, so this is a regression baseline, not a
real-world detection rate.

## Honest limits

- The Sigma evaluator is a teaching subset, not pySigma/sigma-cli; rules
  use standard Sigma syntax for the supported constructs but have not been
  converted to a SIEM backend query.
- The YARA simulator does case-insensitive substring matching of plain
  strings only — no hex strings, regexes, modules or modifiers. Real YARA
  matching is case-sensitive by default; validate with the real engine
  before operational use.
- Fixtures are synthetic and small (4 cases/rule). They catch regressions
  and document intent; they do not measure production false-positive rates.
- Rules are defensive detections only; no offensive tooling is included.

## License

MIT — see [LICENSE](LICENSE).
