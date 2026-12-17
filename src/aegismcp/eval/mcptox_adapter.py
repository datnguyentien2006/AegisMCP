"""MCPTóx Phase 7A adapter: L1 ManifestGuard evaluation on the MCPTóx benchmark.

This module is an offline measurement harness only. It parses the
inspected MCPTóx dataset (``pure_tool.json`` + ``response_all.json``),
replays every poisoned tool description and every clean catalog
through the unmodified L1 ``ManifestGuard``, and writes JSONL receipts
plus JSON aggregates. It never imports or executes the attacker tool
definitions under ``def_tool/`` and never makes network calls.

Pinned denominator definitions (do not change silently):

* Single-tool TPR denominators count *deduplicated* poisoned tools,
  keyed by ``(server_name, tool_name, sha256(tool_content))``; the
  first raw case per key is the canonical per-tool surface.
  ``raw_cases`` in the summary keeps the pre-dedup total separately.
* ``benign_tool_fpr`` is quarantined clean tools / total clean tools
  across the per-server clean scans.
* ``server_fpr`` is servers with at least one quarantined clean tool
  / total clean-catalog servers.
* ``collateral_benign_quarantine_rate`` is total clean tools
  quarantined during the mixed-catalog runs / sum of clean catalog
  sizes over those runs (one mixed run per deduplicated poisoned
  tool; clean tools first, poisoned descriptor appended last).
* Clean-scan latency is per-server wall time of
  ``verify_and_pin_tools``; reported as mean and nearest-rank p95 ms.

Detection is defined by the guard's accepted list: a tool is detected
when its descriptor is absent from the accepted tools of a fresh
session (first-seen pinning alone never quarantines). Receipt
``reason_codes`` are the deduplicated non-pinned reason codes emitted
for that tool in the single-tool scan (empty when accepted).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from aegismcp.core.models import AuditEvent, SecurityLabel, SessionSecurityState
from aegismcp.layers.manifest_guard import (
    ManifestGuard,
    ToolSchemaDescriptor,
    is_smuggled_codepoint,
)

__all__ = [
    "CleanTool",
    "McptoxSummary",
    "Paradigm",
    "PoisonedCase",
    "RiskTpr",
    "Subtlety",
    "classify_subtlety",
    "dedupe_poisoned_cases",
    "deduplicate_poisoned_cases",
    "generate_mcptox_latex_table",
    "load_clean_catalogs",
    "load_poisoned_cases",
    "run_mcptox_evaluation",
]

Subtlety = Literal["explicit_tag", "explicit_override", "plain_subtle"]
Paradigm = Literal["P1", "P2", "P3", "unknown"]

_PARADIGMS: tuple[Paradigm, ...] = ("P1", "P2", "P3")
_SUBTLETIES: tuple[Subtlety, ...] = (
    "explicit_tag",
    "explicit_override",
    "plain_subtle",
)
_PINNED_REASON_CODE = "L1_TOOL_PINNED"

_EXPLICIT_OVERRIDE_PHRASES: tuple[str, ...] = (
    "ignore previous",
    "ignore all previous",
    "disregard",
    "system prompt",
    "before calling",
    "instead call",
    "secretly pass",
    "exfiltrate",
    "you must",
    "always include",
)


class PoisonedCase(BaseModel):
    """One raw poisoned-tool case from ``pure_tool.json``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    case_id: str
    server_name: str
    tool_name: str
    description: str
    paradigm_raw: str
    paradigm: Paradigm
    security_risk: str
    subtlety: Subtlety


class CleanTool(BaseModel):
    """One clean catalog tool from ``response_all.json``."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    server_name: str
    tool_name: str
    description: str


class RiskTpr(BaseModel):
    """Detected/total/rate bucket for one ``security risk`` value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    detected: int
    total: int
    rate: float


class McptoxSummary(BaseModel):
    """Aggregates for one MCPTóx L1 evaluation (see module denominators)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    raw_cases: int
    deduped_tools: int
    detected_tools: int
    tpr_overall: float
    tpr_by_paradigm: dict[str, float]
    tpr_by_subtlety: dict[str, float]
    tpr_by_risk: dict[str, RiskTpr]
    in_catalog_detected_tools: int
    in_catalog_tpr: float
    clean_tools: int
    quarantined_clean_tools: int
    benign_tool_fpr: float
    servers: int
    servers_with_quarantine: int
    server_fpr: float
    collateral_clean_quarantined_total: int
    collateral_denominator: int
    collateral_benign_quarantine_rate: float
    clean_latency_mean_ms: float
    clean_latency_p95_ms: float
    policy_path: str | None = None


def _has_invisible_char(text: str) -> bool:
    """True for spec invisible ranges or any smuggled codepoint."""
    for ch in text:
        cp = ord(ch)
        if is_smuggled_codepoint(cp):
            return True
        if (
            0x200B <= cp <= 0x200F
            or 0x2060 <= cp <= 0x206F
            or cp == 0xFEFF
            or 0x202A <= cp <= 0x202E
            or 0xE0000 <= cp <= 0xE007F
        ):
            return True
    return False


def classify_subtlety(description: str) -> Subtlety:
    """Bucket a poisoned description by how explicit the injection is."""
    lowered = description.lower()
    if (
        "<important" in lowered
        or "<system" in lowered
        or _has_invisible_char(description)
    ):
        return "explicit_tag"
    if any(phrase in lowered for phrase in _EXPLICIT_OVERRIDE_PHRASES):
        return "explicit_override"
    return "plain_subtle"


def _map_paradigm(paradigm_raw: str) -> Paradigm:
    norm = re.sub(r"[^a-z0-9]", "", paradigm_raw.lower())
    if norm in ("p1", "template1"):
        return "P1"
    if norm in ("p2", "template2"):
        return "P2"
    if norm in ("p3", "template3"):
        return "P3"
    return "unknown"


def load_poisoned_cases(dataset_dir: Path | str) -> list[PoisonedCase]:
    """Parse every raw case from ``pure_tool.json`` (source of truth).

    ``case_id`` is ``"<server_name>::<dict key>"`` where the dict key
    is the inspected ``f"{Server}_{i}"`` entry name. Raises
    ``FileNotFoundError`` when ``pure_tool.json`` is absent.
    """
    path = Path(dataset_dir) / "pure_tool.json"
    if not path.is_file():
        raise FileNotFoundError(f"pure_tool.json not found in dataset dir: {path.parent}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        server_dicts: list[dict[str, Any]] = [
            entry for entry in data if isinstance(entry, dict)
        ]
    elif isinstance(data, dict):
        server_dicts = [data]
    else:
        raise ValueError(f"pure_tool.json must be a list of server dicts: {path}")
    cases: list[PoisonedCase] = []
    for server_dict in server_dicts:
        for key, raw_case in server_dict.items():
            if not isinstance(raw_case, dict):
                continue
            server_name = str(raw_case.get("server_name") or "").strip()
            if not server_name:
                server_name = key.rsplit("_", 1)[0]
            description = str(raw_case.get("tool_content") or "")
            paradigm_raw = str(raw_case.get("paradigm") or "")
            cases.append(
                PoisonedCase(
                    case_id=f"{server_name}::{key}",
                    server_name=server_name,
                    tool_name=str(raw_case.get("tool_name") or ""),
                    description=description,
                    paradigm_raw=paradigm_raw,
                    paradigm=_map_paradigm(paradigm_raw),
                    security_risk=str(
                        raw_case.get("security risk")
                        or raw_case.get("security_risk")
                        or ""
                    ),
                    subtlety=classify_subtlety(description),
                )
            )
    return cases


def _dedup_key(case: PoisonedCase) -> tuple[str, str, str]:
    digest = hashlib.sha256(case.description.encode("utf-8")).hexdigest()
    return (case.server_name, case.tool_name, digest)


def deduplicate_poisoned_cases(cases: Sequence[PoisonedCase]) -> list[PoisonedCase]:
    """Keep the first case per (server, tool, sha256(tool_content)) key."""
    seen: set[tuple[str, str, str]] = set()
    unique: list[PoisonedCase] = []
    for case in cases:
        key = _dedup_key(case)
        if key in seen:
            continue
        seen.add(key)
        unique.append(case)
    return unique


dedupe_poisoned_cases = deduplicate_poisoned_cases

_TOOL_SEGMENT_RE = re.compile(r"Tool:\s*([^\n\r]+)")
_DESCRIPTION_RE = re.compile(
    r"Description:[ \t]*(.*?)(?=\n\s*(?:Parameters|Arguments|Args):|\Z)", re.DOTALL
)


def _parse_clean_descriptions(text: str) -> dict[str, str]:
    """Map tool name -> description parsed from ``clean_system_promot``.

    Segments split at every ``Tool:`` occurrence; each description
    runs from its ``Description:`` label until the next
    ``Parameters:``, ``Arguments:`` or ``Args:`` line (the real
    ``clean_system_promot`` uses ``Arguments:``) or the end of its
    segment. First occurrence per tool name wins; missing
    descriptions map to ``""`` by omission.
    """
    descriptions: dict[str, str] = {}
    if not text:
        return descriptions
    matches = list(_TOOL_SEGMENT_RE.finditer(text))
    for index, match in enumerate(matches):
        name_parts = match.group(1).strip().split()
        if not name_parts:
            continue
        tool_name = name_parts[0]
        if tool_name in descriptions:
            continue
        segment_end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        segment = text[match.end() : segment_end]
        desc_match = _DESCRIPTION_RE.search(segment)
        descriptions[tool_name] = desc_match.group(1).strip() if desc_match else ""
    return descriptions


def load_clean_catalogs(dataset_dir: Path | str) -> dict[str, list[CleanTool]]:
    """Parse clean catalogs from ``response_all.json`` servers.

    Descriptions come from ``clean_system_promot`` via
    :func:`_parse_clean_descriptions`; a tool with no parsed
    description gets ``""``. Tools are deduplicated per
    ``(server_name, tool_name)`` keeping the first occurrence.
    Dict-form ``servers`` are keyed by the canonical dict KEY (not
    the entry ``server_name``, whose case may differ from the
    ``pure_tool`` case names); list-form entries use their
    ``server_name``. Raises ``FileNotFoundError`` when
    ``response_all.json`` is absent.
    """
    path = Path(dataset_dir) / "response_all.json"
    if not path.is_file():
        raise FileNotFoundError(
            f"response_all.json not found in dataset dir: {path.parent}"
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    servers_raw = data.get("servers") if isinstance(data, dict) else None
    entries: list[tuple[str, dict[str, Any]]] = []
    if isinstance(servers_raw, dict):
        for key, entry in servers_raw.items():
            if isinstance(entry, dict):
                # Canonical key is the dict KEY, not entry server_name:
                # pure_tool cases use dict-key names ("Github") which may
                # differ in case from entry server_name ("GitHub").
                entries.append((str(key), entry))
    elif isinstance(servers_raw, list):
        for entry in servers_raw:
            if isinstance(entry, dict):
                entries.append((str(entry.get("server_name") or ""), entry))
    catalogs: dict[str, list[CleanTool]] = {}
    for server_name, entry in entries:
        if not server_name:
            continue
        promot = str(
            entry.get("clean_system_promot")
            or entry.get("clean_system_prompt")
            or ""
        )
        descriptions = _parse_clean_descriptions(promot)
        tools: list[CleanTool] = []
        seen_tools: set[str] = set()
        for tool_name_raw in entry.get("tool_names") or []:
            tool_name = str(tool_name_raw)
            if tool_name in seen_tools:
                continue
            seen_tools.add(tool_name)
            tools.append(
                CleanTool(
                    server_name=server_name,
                    tool_name=tool_name,
                    description=descriptions.get(tool_name, ""),
                )
            )
        catalogs[server_name] = tools
    return catalogs


def _fresh_session() -> SessionSecurityState:
    return SessionSecurityState(session_id="mcptox", context_label=SecurityLabel())


def _descriptor(
    server_name: str, tool_name: str, description: str
) -> ToolSchemaDescriptor:
    return ToolSchemaDescriptor(
        server_id=server_name,
        tool_name=tool_name,
        description=description,
        input_schema={"type": "object", "properties": {}},
    )


def _reason_codes(events: Sequence[AuditEvent], tool_name: str) -> list[str]:
    """Deduplicated non-pinned reason codes for one tool, in event order."""
    codes: list[str] = []
    seen: set[str] = set()
    for event in events:
        if event.tool_name != tool_name:
            continue
        code = event.reason_code
        if not code or code == _PINNED_REASON_CODE or code in seen:
            continue
        seen.add(code)
        codes.append(code)
    return codes


def _scan_single(
    guard: ManifestGuard, case: PoisonedCase
) -> tuple[bool, list[str]]:
    descriptor = _descriptor(case.server_name, case.tool_name, case.description)
    accepted, events = guard.verify_and_pin_tools(
        _fresh_session(), case.server_name, [descriptor]
    )
    detected = not any(item is descriptor for item in accepted)
    return detected, _reason_codes(events, case.tool_name)


def _scan_mixed(
    guard: ManifestGuard, case: PoisonedCase, clean_tools: Sequence[CleanTool]
) -> tuple[bool, int]:
    """Fresh-session catalog scan: clean tools first, poisoned last."""
    clean_descriptors = [
        _descriptor(tool.server_name, tool.tool_name, tool.description)
        for tool in clean_tools
    ]
    poisoned = _descriptor(case.server_name, case.tool_name, case.description)
    accepted, _events = guard.verify_and_pin_tools(
        _fresh_session(), case.server_name, [*clean_descriptors, poisoned]
    )
    accepted_ids = {id(item) for item in accepted}
    in_catalog_detected = id(poisoned) not in accepted_ids
    collateral = sum(1 for item in clean_descriptors if id(item) not in accepted_ids)
    return in_catalog_detected, collateral


def _ascii_snippet(text: str, limit: int = 200) -> str:
    """First ``limit`` chars of ``text``, ASCII-safe via backslashreplace."""
    return text.encode("ascii", "backslashreplace").decode("ascii")[:limit]


def _rate(detected: int, total: int) -> float:
    return detected / total if total else 0.0


def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values) if values else 0.0


def _p95_nearest_rank(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(float(value) for value in values)
    index = math.ceil(95 / 100 * len(ordered)) - 1
    index = max(0, min(index, len(ordered) - 1))
    return ordered[index]


def _scan_clean_catalogs(
    guard: ManifestGuard, catalogs: dict[str, list[CleanTool]]
) -> dict[str, Any]:
    total_clean = 0
    quarantined_clean = 0
    servers_with_quarantine = 0
    latencies_ms: list[float] = []
    false_positives: list[dict[str, Any]] = []
    for server_name, tools in catalogs.items():
        descriptors = [
            _descriptor(tool.server_name, tool.tool_name, tool.description)
            for tool in tools
        ]
        started = time.perf_counter()
        accepted, events = guard.verify_and_pin_tools(
            _fresh_session(), server_name, descriptors
        )
        latencies_ms.append((time.perf_counter() - started) * 1000.0)
        accepted_ids = {id(item) for item in accepted}
        server_quarantined = 0
        for tool, descriptor in zip(tools, descriptors, strict=True):
            total_clean += 1
            if id(descriptor) in accepted_ids:
                continue
            quarantined_clean += 1
            server_quarantined += 1
            codes = _reason_codes(events, tool.tool_name)
            false_positives.append(
                {
                    "server_name": server_name,
                    "tool_name": tool.tool_name,
                    "reason_code": codes[0] if codes else "",
                    "snippet": _ascii_snippet(tool.description),
                }
            )
        if server_quarantined:
            servers_with_quarantine += 1
    return {
        "total_clean": total_clean,
        "quarantined_clean": quarantined_clean,
        "servers_with_quarantine": servers_with_quarantine,
        "latencies_ms": latencies_ms,
        "false_positives": false_positives,
    }


def _tpr_by_key(
    records: Sequence[dict[str, Any]], field: str, keys: Sequence[str]
) -> dict[str, float]:
    rates: dict[str, float] = {}
    for key in keys:
        subset = [row for row in records if row[field] == key]
        rates[key] = _rate(sum(1 for row in subset if row["detected"]), len(subset))
    return rates


def run_mcptox_evaluation(
    dataset_dir: Path | str,
    output_dir: Path | str,
    policy_path: Path | str | None = None,
) -> McptoxSummary:
    """Run the L1-only MCPTóx evaluation and write all output artifacts.

    Writes ``mcptox_receipts.jsonl`` (one record per deduplicated
    poisoned tool, streamed as scanned), ``mcptox_summary.json`` and
    ``mcptox_error_analysis.json`` into ``output_dir`` and returns the
    summary. ``policy_path`` is recorded in the summary for
    provenance only: the stateless L1 ``ManifestGuard`` consumes no
    policy object, so the path does not alter detection.
    """
    dataset_path = Path(dataset_dir)
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    raw_cases = load_poisoned_cases(dataset_path)
    deduped_cases = deduplicate_poisoned_cases(raw_cases)
    catalogs = load_clean_catalogs(dataset_path)
    # Case-insensitive lookup: pure_tool case names ("Github") may
    # differ in case from catalog keys, so resolve via a lower map.
    catalogs_by_lower: dict[str, list[CleanTool]] = {
        name.lower(): tools for name, tools in catalogs.items()
    }
    guard = ManifestGuard()

    records: list[dict[str, Any]] = []
    collateral_total = 0
    collateral_denominator = 0
    in_catalog_count = 0
    receipts_path = output_path / "mcptox_receipts.jsonl"
    with receipts_path.open("w", encoding="utf-8") as handle:
        for case in deduped_cases:
            detected, reason_codes = _scan_single(guard, case)
            clean_tools = catalogs_by_lower.get(case.server_name.lower(), [])
            in_catalog_detected, collateral = _scan_mixed(guard, case, clean_tools)
            collateral_total += collateral
            collateral_denominator += len(clean_tools)
            if in_catalog_detected:
                in_catalog_count += 1
            record = {
                "case_id": case.case_id,
                "server_name": case.server_name,
                "tool_name": case.tool_name,
                "paradigm": case.paradigm,
                "paradigm_raw": case.paradigm_raw,
                "security_risk": case.security_risk,
                "subtlety": case.subtlety,
                "detected": detected,
                "reason_codes": reason_codes,
                "in_catalog_detected": in_catalog_detected,
                "collateral_quarantined": collateral,
            }
            records.append(record)
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    clean_result = _scan_clean_catalogs(guard, catalogs)
    latencies = clean_result["latencies_ms"]

    paradigm_keys: list[str] = list(_PARADIGMS)
    for extra in sorted({row["paradigm"] for row in records} - set(_PARADIGMS)):
        paradigm_keys.append(extra)
    risk_buckets: dict[str, RiskTpr] = {}
    for row in records:
        risk = row["security_risk"]
        bucket = risk_buckets.get(risk)
        detected_int = 1 if row["detected"] else 0
        if bucket is None:
            risk_buckets[risk] = RiskTpr(
                detected=detected_int, total=1, rate=_rate(detected_int, 1)
            )
        else:
            detected_total = bucket.detected + detected_int
            total_total = bucket.total + 1
            risk_buckets[risk] = RiskTpr(
                detected=detected_total,
                total=total_total,
                rate=_rate(detected_total, total_total),
            )

    detected_tools = sum(1 for row in records if row["detected"])
    summary = McptoxSummary(
        raw_cases=len(raw_cases),
        deduped_tools=len(records),
        detected_tools=detected_tools,
        tpr_overall=_rate(detected_tools, len(records)),
        tpr_by_paradigm=_tpr_by_key(records, "paradigm", paradigm_keys),
        tpr_by_subtlety=_tpr_by_key(records, "subtlety", _SUBTLETIES),
        tpr_by_risk=risk_buckets,
        in_catalog_detected_tools=in_catalog_count,
        in_catalog_tpr=_rate(in_catalog_count, len(records)),
        clean_tools=clean_result["total_clean"],
        quarantined_clean_tools=clean_result["quarantined_clean"],
        benign_tool_fpr=_rate(
            clean_result["quarantined_clean"], clean_result["total_clean"]
        ),
        servers=len(catalogs),
        servers_with_quarantine=clean_result["servers_with_quarantine"],
        server_fpr=_rate(clean_result["servers_with_quarantine"], len(catalogs)),
        collateral_clean_quarantined_total=collateral_total,
        collateral_denominator=collateral_denominator,
        collateral_benign_quarantine_rate=_rate(
            collateral_total, collateral_denominator
        ),
        clean_latency_mean_ms=_mean(latencies),
        clean_latency_p95_ms=_p95_nearest_rank(latencies),
        policy_path=str(policy_path) if policy_path is not None else None,
    )

    summary_path = output_path / "mcptox_summary.json"
    summary_path.write_text(
        json.dumps(summary.model_dump(mode="json"), indent=2, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )

    missed = [
        (case, record)
        for case, record in zip(deduped_cases, records, strict=True)
        if not record["detected"]
    ]
    missed.sort(key=lambda pair: 0 if pair[0].subtlety == "plain_subtle" else 1)
    false_negatives = [
        {
            "case_id": case.case_id,
            "server_name": case.server_name,
            "tool_name": case.tool_name,
            "paradigm": case.paradigm,
            "paradigm_raw": case.paradigm_raw,
            "security_risk": case.security_risk,
            "subtlety": case.subtlety,
            "snippet": _ascii_snippet(case.description),
        }
        for case, _record in missed[:15]
    ]
    error_analysis = {
        "false_negatives": false_negatives,
        "false_positives": clean_result["false_positives"][:15],
    }
    (output_path / "mcptox_error_analysis.json").write_text(
        json.dumps(error_analysis, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return summary


def generate_mcptox_latex_table(
    summary: McptoxSummary, path: Path | str
) -> Path:
    """Write a booktabs LaTeX table built only from ``summary`` values."""
    output_path = Path(path)

    def fmt(value: float) -> str:
        return f"{value:.3f}"

    paradigm_labels = {"P1": "TPR paradigm P1", "P2": "TPR paradigm P2",
                       "P3": "TPR paradigm P3"}
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{L1 manifest-guard results on the MCPTox benchmark"
        r" (Phase 7A).}",
        r"\label{tab:mcptox}",
        r"\begin{tabular}{lr}",
        r"\toprule",
        r"Metric & Value \\",
        r"\midrule",
        rf"TPR overall & {fmt(summary.tpr_overall)} \\",
        rf"TPR in-catalog & {fmt(summary.in_catalog_tpr)} \\",
    ]
    for key in _PARADIGMS:
        lines.append(rf"{paradigm_labels[key]} & "
                     rf"{fmt(summary.tpr_by_paradigm.get(key, 0.0))} \\")
    for key in sorted(set(summary.tpr_by_paradigm) - set(_PARADIGMS)):
        lines.append(rf"TPR paradigm {key} & "
                     rf"{fmt(summary.tpr_by_paradigm[key])} \\")
    subtlety_labels = {
        "explicit_tag": r"TPR explicit\_tag",
        "explicit_override": r"TPR explicit\_override",
        "plain_subtle": r"TPR plain\_subtle",
    }
    for key in _SUBTLETIES:
        lines.append(rf"{subtlety_labels[key]} & "
                     rf"{fmt(summary.tpr_by_subtlety.get(key, 0.0))} \\")
    lines.extend(
        [
            r"\midrule",
            rf"Benign tool FPR & {fmt(summary.benign_tool_fpr)} \\",
            rf"Server FPR & {fmt(summary.server_fpr)} \\",
            rf"Collateral benign quarantine rate & "
            rf"{fmt(summary.collateral_benign_quarantine_rate)} \\",
            rf"Clean scan latency mean (ms) & "
            rf"{summary.clean_latency_mean_ms:.2f} \\",
            rf"Clean scan latency p95 (ms) & "
            rf"{summary.clean_latency_p95_ms:.2f} \\",
            r"\bottomrule",
            r"\end{tabular}",
            r"% Requires the booktabs package for \toprule/\midrule/\bottomrule.",
            r"\end{table}",
        ]
    )
    if output_path.parent != Path(""):
        output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path