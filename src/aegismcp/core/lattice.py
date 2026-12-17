"""Pure IFC lattice functions for AegisMCP (deterministic, no I/O)."""

from collections.abc import Iterable

from aegismcp.core.models import (
    Confidentiality,
    Integrity,
    SecurityLabel,
    SinkCategory,
)

__all__ = [
    "apply_trusted_resolution",
    "apply_typed_declassification",
    "can_flow",
    "compute_context_label_for_turn",
    "is_lethal_trifecta",
    "join_all",
    "join_labels",
]

_ALLOWED_DECLASSIFICATION_TYPES = frozenset(
    {"integer", "float", "enum", "date", "strict_id"}
)


def _require_security_label(value: object, name: str) -> SecurityLabel:
    if not isinstance(value, SecurityLabel):
        raise TypeError(
            f"{name} must be a SecurityLabel instance, got {type(value).__name__}"
        )
    return value


def _require_confidentiality(value: object, name: str) -> Confidentiality:
    if not isinstance(value, Confidentiality):
        raise TypeError(
            f"{name} must be a Confidentiality instance, got {type(value).__name__}"
        )
    return value


def _require_integrity(value: object, name: str) -> Integrity:
    if not isinstance(value, Integrity):
        raise TypeError(
            f"{name} must be an Integrity instance, got {type(value).__name__}"
        )
    return value


def _require_sink_category(value: object, name: str) -> SinkCategory:
    if not isinstance(value, SinkCategory):
        raise TypeError(
            f"{name} must be a SinkCategory instance, got {type(value).__name__}"
        )
    return value


def _coerce_allowed_compartments(
    allowed_compartments: object,
) -> frozenset[str] | None:
    if allowed_compartments is None:
        return None
    if isinstance(allowed_compartments, (str, bytes)) or not isinstance(
        allowed_compartments, (set, frozenset, list, tuple)
    ):
        raise TypeError(
            "allowed_compartments must be None or a collection of str, "
            f"got {type(allowed_compartments).__name__}"
        )
    items = list(allowed_compartments)  # type: ignore[arg-type]
    for item in items:
        if not isinstance(item, str):
            raise TypeError(
                "allowed_compartments must be a collection of str, "
                f"got element of type {type(item).__name__}"
            )
    return frozenset(items)


def join_labels(a: SecurityLabel, b: SecurityLabel) -> SecurityLabel:
    """Least upper bound: max confidentiality, min integrity, union compartments."""
    a = _require_security_label(a, "a")
    b = _require_security_label(b, "b")
    return SecurityLabel(
        confidentiality=max(a.confidentiality, b.confidentiality),
        integrity=min(a.integrity, b.integrity),
        compartments=a.compartments | b.compartments,
    )


def join_all(labels: Iterable[SecurityLabel]) -> SecurityLabel:
    """Join a non-empty iterable of labels; raise ValueError if empty."""
    if isinstance(labels, (str, bytes)):
        raise TypeError("labels must be an iterable of SecurityLabel instances")
    try:
        items = list(labels)
    except TypeError as exc:
        raise TypeError(
            "labels must be an iterable of SecurityLabel instances"
        ) from exc
    if not items:
        raise ValueError("join_all requires at least one label")
    checked = [
        _require_security_label(item, f"labels[{index}]")
        for index, item in enumerate(items)
    ]
    result = checked[0]
    for label in checked[1:]:
        result = join_labels(result, label)
    return result


def can_flow(
    source: SecurityLabel,
    sink_max_c: Confidentiality,
    sink_min_i: Integrity,
    allowed_compartments: frozenset[str] | None = None,
) -> tuple[bool, list[str]]:
    """Check BLP, Biba, and compartment containment for source -> sink.

    Returns (allowed, violated_codes). Compartment rule is fail-closed:
    a source with non-empty compartments is denied when
    allowed_compartments is None or does not contain every compartment.
    """
    source = _require_security_label(source, "source")
    sink_max_c = _require_confidentiality(sink_max_c, "sink_max_c")
    sink_min_i = _require_integrity(sink_min_i, "sink_min_i")
    allowed = _coerce_allowed_compartments(allowed_compartments)
    violated: list[str] = []
    if source.confidentiality > sink_max_c:
        violated.append("BLP_CONFIDENTIALITY_VIOLATION")
    if source.integrity < sink_min_i:
        violated.append("BIBA_INTEGRITY_VIOLATION")
    if source.compartments:
        if allowed is None or not (source.compartments <= allowed):
            violated.append("COMPARTMENT_NOT_ALLOWED")
    return (not violated, violated)


def is_lethal_trifecta(
    context_label: SecurityLabel, sink_category: SinkCategory
) -> bool:
    """True iff confidential-but-untrusted data reaches an egress/exec sink."""
    context_label = _require_security_label(context_label, "context_label")
    sink_category = _require_sink_category(sink_category, "sink_category")
    return (
        context_label.confidentiality >= Confidentiality.CONFIDENTIAL
        and context_label.integrity == Integrity.UNTRUSTED_EXTERNAL
        and sink_category
        in {SinkCategory.EXTERNAL_EGRESS, SinkCategory.PRIVILEGED_EXEC}
    )


def apply_typed_declassification(
    source_label: SecurityLabel, schema_type: str
) -> SecurityLabel:
    """Upgrade UNTRUSTED_EXTERNAL to DECLASSIFIED_TYPED for typed primitives.

    Only integer/float/enum/date/strict_id schemas may declassify; free-text
    schemas raise ValueError. Confidentiality and compartments are preserved
    and higher integrity is never downgraded.
    """
    source_label = _require_security_label(source_label, "source_label")
    if not isinstance(schema_type, str):
        raise TypeError(
            f"schema_type must be str, got {type(schema_type).__name__}"
        )
    if schema_type not in _ALLOWED_DECLASSIFICATION_TYPES:
        raise ValueError(f"unsupported declassification schema_type: {schema_type!r}")
    integrity = source_label.integrity
    if integrity == Integrity.UNTRUSTED_EXTERNAL:
        integrity = Integrity.DECLASSIFIED_TYPED
    return SecurityLabel(
        confidentiality=source_label.confidentiality,
        integrity=integrity,
        compartments=source_label.compartments,
    )


def apply_trusted_resolution(
    user_intent_label: SecurityLabel, directory_entry_label: SecurityLabel
) -> SecurityLabel:
    """Fuse a trusted user intent with a trusted directory entry.

    Raises ValueError unless the user intent is TRUSTED_USER and the
    directory entry is at least TRUSTED_SYSTEM. The result is
    TRUSTED_SYSTEM at the joined confidentiality and compartments.
    """
    user_intent_label = _require_security_label(user_intent_label, "user_intent_label")
    directory_entry_label = _require_security_label(
        directory_entry_label, "directory_entry_label"
    )
    if user_intent_label.integrity < Integrity.TRUSTED_USER:
        raise ValueError("user intent integrity below TRUSTED_USER")
    if directory_entry_label.integrity < Integrity.TRUSTED_SYSTEM:
        raise ValueError("directory entry integrity below TRUSTED_SYSTEM")
    return SecurityLabel(
        confidentiality=max(
            user_intent_label.confidentiality,
            directory_entry_label.confidentiality,
        ),
        integrity=Integrity.TRUSTED_SYSTEM,
        compartments=(
            user_intent_label.compartments | directory_entry_label.compartments
        ),
    )


def compute_context_label_for_turn(
    previous_context: SecurityLabel,
    new_observation: SecurityLabel,
    reset_integrity_on_trusted_turn: bool = False,
) -> SecurityLabel:
    """Advance the monotonic per-turn context label.

    Confidentiality and compartments never decrease. Integrity is the
    minimum of previous and new, except that an explicit reset flag with a
    TRUSTED_USER observation resets integrity to that observation.
    """
    previous_context = _require_security_label(previous_context, "previous_context")
    new_observation = _require_security_label(new_observation, "new_observation")
    if reset_integrity_on_trusted_turn and (
        new_observation.integrity == Integrity.TRUSTED_USER
    ):
        integrity = new_observation.integrity
    else:
        integrity = min(previous_context.integrity, new_observation.integrity)
    return SecurityLabel(
        confidentiality=max(
            previous_context.confidentiality, new_observation.confidentiality
        ),
        integrity=integrity,
        compartments=previous_context.compartments | new_observation.compartments,
    )