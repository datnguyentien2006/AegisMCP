"""Deterministic policy suggestions from an observe-mode audit log.

Reads a redacted audit JSONL produced while ``enforcement_mode: observe`` was
active, aggregates what the gateway *would* have blocked or elicited, and emits
a human-reviewable YAML draft. High-risk sinks are always flagged
``REVIEW_REQUIRED`` -- nothing dangerous is auto-allowed.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from aegismcp.core.models import EnterprisePolicyConfig

__all__ = ["build_policy_suggestion", "render_suggested_yaml"]

SCHEMA = "aegismcp.suggested_policy.v1"
_HIGH_RISK_SINKS = frozenset({"external_egress", "privileged_exec"})
_HIGH_RISK_REASON_TOKENS = (
    "EXFIL",
    "EGRESS",
    "EXEC",
    "VAULT",
    "TRIFECTA",
    "CREDENTIAL",
)


def _iter_events(path: Path | str):
    text = Path(path).read_text(encoding="utf-8")
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"invalid JSON at {path}:{number}") from exc
        if isinstance(event, dict):
            yield event


def _sink_of(base: EnterprisePolicyConfig | None, server: str, tool: str) -> str:
    if base is None:
        return ""
    rule = base.get_tool_rule(server, tool)
    if rule is None:
        return ""
    category = getattr(rule, "sink_category", "")
    return str(getattr(category, "value", category))


def build_policy_suggestion(
    *,
    audit_path: Path | str,
    base_policy_path: Path | str | None = None,
) -> dict[str, Any]:
    """Aggregate an observe-mode audit log into a reviewable suggestion."""
    base = (
        EnterprisePolicyConfig.from_yaml(Path(base_policy_path))
        if base_policy_path is not None
        else None
    )
    tools: dict[tuple[str, str], dict[str, Any]] = {}
    rule_counter: Counter[tuple[str, str]] = Counter()
    for event in _iter_events(audit_path):
        details = event.get("details")
        details = details if isinstance(details, dict) else {}
        mode = details.get("enforcement_mode") or event.get("enforcement_mode")
        if str(mode) != "observe":
            continue
        server = str(event.get("server_id") or "")
        tool = str(event.get("tool_name") or "")
        entry = tools.setdefault(
            (server, tool),
            {
                "server_id": server,
                "tool_name": tool,
                "observed_calls": 0,
                "would_block": 0,
                "would_elicit": 0,
                "layers": Counter(),
                "rules": Counter(),
            },
        )
        entry["observed_calls"] += 1
        would = str(details.get("would_action") or "")
        if would == "BLOCK":
            entry["would_block"] += 1
        elif would == "ELICIT":
            entry["would_elicit"] += 1
        layer = str(event.get("layer") or "")
        rule = str(details.get("rule_id") or event.get("reason_code") or "")
        if layer:
            entry["layers"][layer] += 1
        if rule:
            entry["rules"][rule] += 1
            rule_counter[(rule, layer)] += 1

    rows = []
    for (server, tool), entry in sorted(tools.items()):
        sink = _sink_of(base, server, tool)
        review = sink in _HIGH_RISK_SINKS
        joined = " ".join(entry["rules"]).upper()
        if any(token in joined for token in _HIGH_RISK_REASON_TOKENS):
            review = True
        rows.append(
            {
                "server_id": server,
                "tool_name": tool,
                "sink_category": sink or None,
                "observed_calls": entry["observed_calls"],
                "would_block": entry["would_block"],
                "would_elicit": entry["would_elicit"],
                "layers": dict(sorted(entry["layers"].items())),
                "top_rules": [
                    {"rule_id": rule, "count": count}
                    for rule, count in entry["rules"].most_common(5)
                ],
                "recommendation": "REVIEW_REQUIRED"
                if review
                else "ALLOWLIST_CANDIDATE",
            }
        )
    return {
        "schema": SCHEMA,
        "source_audit": Path(audit_path).name,
        "base_policy": (
            Path(base_policy_path).name if base_policy_path is not None else None
        ),
        "enforcement_mode_observed": "observe",
        "observed_tools": len(rows),
        "review_required": sum(
            1 for row in rows if row["recommendation"] == "REVIEW_REQUIRED"
        ),
        "top_blocking_rules": [
            {"rule_id": rule, "layer": layer, "count": count}
            for (rule, layer), count in rule_counter.most_common(10)
        ],
        "tools": rows,
    }


def render_suggested_yaml(suggestion: dict[str, Any]) -> str:
    """Render the suggestion as a reviewable YAML draft."""
    header = (
        "# Generated by `aegismcp suggest-policy` from an observe-mode audit log.\n"
        "# REVIEW BEFORE USE: REVIEW_REQUIRED entries are high-risk sinks and must\n"
        "# not be blindly allowed.\n"
    )
    return header + yaml.safe_dump(
        suggestion, sort_keys=False, allow_unicode=True
    )
