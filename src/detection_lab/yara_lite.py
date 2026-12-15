"""Minimal YARA rule parser/simulator for this lab's plain-string rules.

Supports ``meta``, plain quoted ``strings`` and the conditions
``all of them`` / ``any of them`` / ``N of them``. Hex strings, regexes,
modules and modifiers are out of scope — use real YARA for production.
Matching is case-insensitive substring search, which is stricter than
real YARA's default (case-sensitive) for these samples and is noted in
the README as a known difference.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_RULE = re.compile(r"rule\s+(\w+)\s*\{(?P<body>.*?)\n\}", re.DOTALL)
_STRING = re.compile(r'\$(\w+)\s*=\s*"([^"]*)"')
_META = re.compile(r'(\w+)\s*=\s*"([^"]*)"')
_CONDITION = re.compile(r"condition:\s*(.+)")


@dataclass
class YaraRule:
    name: str
    strings: dict[str, str]
    condition: str
    meta: dict[str, str] = field(default_factory=dict)
    path: str = ""


def load_yara_rule(path: Path) -> YaraRule:
    text = path.read_text(encoding="utf-8")
    match = _RULE.search(text)
    if not match:
        raise ValueError(f"no rule block found in {path}")
    body = match["body"]
    strings_section = body.split("strings:", 1)[1].split("condition:", 1)[0] \
        if "strings:" in body else ""
    meta_section = body.split("meta:", 1)[1].split("strings:", 1)[0] \
        if "meta:" in body else ""
    condition_match = _CONDITION.search(body)
    return YaraRule(
        name=match.group(1),
        strings=dict(_STRING.findall(strings_section)),
        condition=condition_match.group(1).strip() if condition_match else "",
        meta=dict(_META.findall(meta_section)),
        path=str(path),
    )


def validate_yara_rule(rule: YaraRule) -> list[str]:
    errors = []
    if not rule.strings:
        errors.append("no strings defined")
    if not re.fullmatch(r"(all|any|\d+) of them", rule.condition):
        errors.append(f"unsupported condition: {rule.condition!r}")
    if "description" not in rule.meta:
        errors.append("missing meta.description")
    if "mitre" not in rule.meta:
        errors.append("missing meta.mitre")
    return errors


def evaluate_yara(rule: YaraRule, text: str) -> bool:
    lowered = text.lower()
    hits = sum(1 for value in rule.strings.values() if value.lower() in lowered)
    if rule.condition == "all of them":
        return hits == len(rule.strings)
    if rule.condition == "any of them":
        return hits >= 1
    needed = int(rule.condition.split(" ", 1)[0])
    return hits >= needed
