"""Minimal Sigma-style rule parser and evaluator (stdlib only).

Supports the subset used by this lab's rules: scalar fields, nested
``logsource``/``detection`` maps, a ``tags`` list, field modifiers
``|contains`` / ``|endswith`` / ``|startswith``, and the conditions
``selection`` and ``selection and not filter``. It is a teaching harness,
not a replacement for the real Sigma toolchain (sigma-cli / pySigma).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

REQUIRED_FIELDS = ("title", "id", "level", "logsource", "detection")
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
_MITRE_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
_BLOCK_SCALAR = re.compile(r"^[|>](?:[+-][1-9]?|[1-9][+-]?)?$")


@dataclass
class SigmaRule:
    title: str
    rule_id: str
    level: str
    logsource: dict[str, str]
    selection: dict[str, str]
    filter_: dict[str, str]
    condition: str
    tags: list[str] = field(default_factory=list)
    description: str = ""
    path: str = ""
    uuid: str = ""

    @property
    def mitre_techniques(self) -> list[str]:
        return [t.removeprefix("attack.").upper() for t in self.tags if _MITRE_TAG.match(t)]


def _parse_simple_yaml(text: str) -> dict:
    """Parse the restricted YAML subset described in the module docstring."""
    root: dict = {}
    stack: list[tuple[int, dict]] = [(-1, root)]
    current_list_key: tuple[dict, str] | None = None
    for line_number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if stripped.startswith("- "):
            item = stripped[2:].strip()
            if item.startswith(("{", "[")):
                raise ValueError(
                    f"unsupported YAML flow collection at line {line_number}"
                )
            if _BLOCK_SCALAR.fullmatch(item):
                raise ValueError(
                    f"unsupported YAML block scalar at line {line_number}"
                )
            if item.startswith(("&", "*", "!")):
                raise ValueError(
                    f"unsupported YAML anchor, alias, or tag at line {line_number}"
                )
            if current_list_key is None:
                raise ValueError(f"list item without a key: {raw!r}")
            container, key = current_list_key
            if not isinstance(container.get(key), list):
                container[key] = []
            container[key].append(item)
            continue
        key, _, value = stripped.partition(":")
        key, value = key.strip(), value.strip()
        quoted = (len(value) >= 2 and value[0] == value[-1]
                  and value[0] in ("'", '"'))
        if not quoted and value.startswith(("{", "[")):
            raise ValueError(
                f"unsupported YAML flow collection at line {line_number}"
            )
        if not quoted and _BLOCK_SCALAR.fullmatch(value):
            raise ValueError(
                f"unsupported YAML block scalar at line {line_number}"
            )
        if not quoted and value.startswith(("&", "*", "!")):
            raise ValueError(
                f"unsupported YAML anchor, alias, or tag at line {line_number}"
            )
        if quoted:
            value = value[1:-1]
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if key in parent:
            raise ValueError(f"duplicate key {key!r} at line {line_number}")
        if value == "":
            child: dict = {}
            parent[key] = child
            stack.append((indent, child))
            current_list_key = (parent, key)
        else:
            parent[key] = value
            current_list_key = None
    return root


def load_rule(path: Path) -> SigmaRule:
    data = _parse_simple_yaml(path.read_text(encoding="utf-8"))
    detection = data.get("detection", {})
    return SigmaRule(
        title=data.get("title", ""),
        rule_id=data.get("name") or data.get("id", ""),
        uuid=data.get("id", ""),
        level=data.get("level", ""),
        logsource=data.get("logsource", {}),
        selection=detection.get("selection", {}),
        filter_=detection.get("filter", {}),
        condition=detection.get("condition", ""),
        tags=data.get("tags", []) if isinstance(data.get("tags"), list) else [],
        description=data.get("description", "") if isinstance(data.get("description"), str) else "",
        path=str(path),
    )


def validate_rule(rule: SigmaRule) -> list[str]:
    """Return a list of validation errors (empty means valid)."""
    errors = []
    if not rule.title:
        errors.append("missing title")
    if not rule.rule_id:
        errors.append("missing id")
    if rule.uuid and not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rule.uuid):
        errors.append("id is not a UUID (sigma-cli requirement)")
    if rule.level not in VALID_LEVELS:
        errors.append(f"invalid level: {rule.level!r}")
    if not rule.logsource:
        errors.append("missing logsource")
    if not rule.selection:
        errors.append("missing detection.selection")
    if rule.condition not in ("selection", "selection and not filter"):
        errors.append(f"unsupported condition: {rule.condition!r}")
    if rule.condition == "selection and not filter" and not rule.filter_:
        errors.append("condition uses filter but no filter is defined")
    if not rule.mitre_techniques:
        errors.append("no MITRE ATT&CK technique tag (attack.tXXXX)")
    for field_name in list(rule.selection) + list(rule.filter_):
        if "|" in field_name:
            modifier = field_name.split("|", 1)[1]
            if modifier not in ("contains", "endswith", "startswith"):
                errors.append(f"unsupported modifier: {modifier}")
    return errors


def _field_matches(field_name: str, expected: str, event: dict) -> bool:
    name, _, modifier = field_name.partition("|")
    if name not in event:
        return False
    actual = str(event[name])
    if modifier == "contains":
        return expected.lower() in actual.lower()
    if modifier == "endswith":
        return actual.lower().endswith(expected.lower())
    if modifier == "startswith":
        return actual.lower().startswith(expected.lower())
    return actual.lower() == expected.lower()


def _block_matches(block: dict[str, str], event: dict) -> bool:
    return all(_field_matches(k, v, event) for k, v in block.items())


def evaluate(rule: SigmaRule, event: dict) -> bool:
    """True when the event matches the rule's condition."""
    if not _block_matches(rule.selection, event):
        return False
    if rule.condition == "selection and not filter":
        return not _block_matches(rule.filter_, event)
    return True
