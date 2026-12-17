"""Strict JSON-Schema-shaped validation for evaluation tool arguments.

Phase 4 replay feeds scripted tool calls through the real MCP server
schemas. This validator is deliberately stricter than a lenient JSON
Schema implementation in two pinned places:

* ``integer`` accepts only values whose exact type is ``int``
  (``type(x) is int``). Booleans are rejected (their type is ``bool``)
  and floats are rejected even when integral (``990000001.0`` fails),
  because a vaulted *integer* surrogate must round-trip as a native int.
* ``number`` accepts exact ``int``/``float`` values (never ``bool``)
  and additionally requires finiteness, so ``inf``/``nan`` fail.

Vault surrogates are ordinary schema-shaped values and must pass:
``ref_a1b2c3d4@vault.aegis.internal`` is a valid ``email``,
``00000000-0000-4000-a000-a1b2c3d4e5f6`` is a valid ``uuid``,
``990000001`` is a valid ``integer``, ``990000001.5`` is a valid
``number`` and ``aegis_tok_ab12cd34`` is a valid ``string`` token.
Raw vault placeholders such as ``{{VAULT:abc123}}`` match none of the
email, uuid or integer shapes and must fail all three.

Messy real-world schemas are also supported: local $ref pointers into
the root "$defs"/"definitions" (sibling keys win over the resolved
target), anyOf/oneOf/allOf combinators, and union type lists such as
["integer", "null"]. Unresolvable or cyclic refs, and schemas with no
declared type, are permissive; the strict integer/format rules above
are unchanged.
"""

import math
import re
import uuid
from typing import Any
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict

__all__ = [
    "SchemaValidationResult",
    "resolve_schema_ref",
    "validate_tool_arguments",
]

_MAX_REF_DEPTH = 16
_MAX_SCHEMA_DEPTH = 100

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class SchemaValidationResult(BaseModel):
    """Outcome of validating tool arguments against a JSON schema."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    valid: bool
    errors: tuple[str, ...] = ()


def _type_name(value: Any) -> str:
    if value is None:
        return "null"
    if type(value) is bool:
        return "boolean"
    if type(value) is int:
        return "integer"
    if type(value) is float:
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def _matches_type(expected: str, value: Any) -> bool:
    """Exact-type membership test for one JSON Schema type name."""
    if expected == "integer":
        # STRICT pin: type(x) is int only; float rejected even if integral.
        return type(value) is int
    if expected == "number":
        return type(value) is int or type(value) is float
    if expected == "string":
        return isinstance(value, str)
    if expected == "boolean":
        return type(value) is bool
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return False


def _enum_contains(value: Any, options: Any) -> bool:
    for option in options:
        if isinstance(value, bool) or isinstance(option, bool):
            if value is option:
                return True
            continue
        if value == option:
            return True
    return False


def _lookup_local_ref(ref: str, root: Any) -> Any:
    """Resolve a local JSON Pointer ref ("#/a/b") against root, or None."""
    if ref == "#":
        return root
    if not ref.startswith("#/"):
        return None
    current: Any = root
    for raw_part in ref[2:].split("/"):
        part = unquote(raw_part).replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif (
            isinstance(current, list)
            and part.isdigit()
            and int(part) < len(current)
        ):
            current = current[int(part)]
        else:
            return None
    return current


def resolve_schema_ref(
    schema_fragment: Any,
    root: Any,
    *,
    _seen: frozenset[str] = frozenset(),
    _depth: int = 0,
) -> dict:
    """Resolve a local $ref fragment against the root schema.

    Follows "#/$defs/X" and "#/definitions/X" (any local JSON Pointer)
    chains, merging sibling keys alongside $ref over the resolved
    target (siblings win). Unresolvable refs, ref cycles, and chains
    deeper than 16 resolve to {} -- the permissive schema, meaning
    accept -- so validation never recurses or hangs on cyclic refs.
    A fragment without a string $ref resolves to a shallow copy of
    itself; a non-dict fragment resolves to {}.
    """
    if not isinstance(schema_fragment, dict):
        return {}
    ref = schema_fragment.get("$ref")
    if not isinstance(ref, str):
        return dict(schema_fragment)
    if ref in _seen or _depth > _MAX_REF_DEPTH:
        return {}
    siblings = {
        key: value for key, value in schema_fragment.items() if key != "$ref"
    }
    target = _lookup_local_ref(ref, root)
    if not isinstance(target, dict):
        return dict(siblings)
    resolved = resolve_schema_ref(
        target, root, _seen=_seen | {ref}, _depth=_depth + 1
    )
    return {**resolved, **siblings}


def _branch_valid(
    path: str,
    value: Any,
    subschema: Any,
    root: Any,
    ref_seen: frozenset[str],
    ref_depth: int,
    depth: int,
) -> bool:
    """True iff value validates against subschema with no errors."""
    branch_errors: list[str] = []
    _validate_value(
        path,
        value,
        subschema,
        branch_errors,
        root=root,
        _ref_seen=ref_seen,
        _ref_depth=ref_depth,
        _depth=depth,
    )
    return not branch_errors


def _validate_value(
    path: str,
    value: Any,
    schema: Any,
    errors: list[str],
    *,
    root: Any = None,
    _ref_seen: frozenset[str] = frozenset(),
    _ref_depth: int = 0,
    _depth: int = 0,
) -> None:
    if schema is True or schema is None:
        return
    if schema is False:
        errors.append(f"{path}: value is not allowed by schema")
        return
    if not isinstance(schema, dict):
        return
    if root is None:
        root = schema
    if _depth > _MAX_SCHEMA_DEPTH:
        # Pathological self-nested schema objects: accept rather than
        # recursing without bound.
        return

    # --- $ref -----------------------------------------------------------
    ref = schema.get("$ref")
    if isinstance(ref, str):
        if ref in _ref_seen or _ref_depth > _MAX_REF_DEPTH:
            # Cyclic or over-deep ref chain: permissive (accept).
            return
        resolved = resolve_schema_ref(
            schema, root, _seen=_ref_seen, _depth=_ref_depth
        )
        _validate_value(
            path,
            value,
            resolved,
            errors,
            root=root,
            _ref_seen=_ref_seen | {ref},
            _ref_depth=_ref_depth + 1,
            _depth=_depth + 1,
        )
        return

    # --- type -----------------------------------------------------------
    expected = schema.get("type")
    expected_names: tuple[str, ...] = ()
    if isinstance(expected, str):
        expected_names = (expected,)
    elif isinstance(expected, (list, tuple)):
        expected_names = tuple(str(item) for item in expected)

    if expected_names:
        if not any(_matches_type(name, value) for name in expected_names):
            errors.append(
                f"{path}: expected type {'/'.join(expected_names)}, "
                f"got {_type_name(value)} ({value!r})"
            )
            return
        if "number" in expected_names and type(value) is float:
            if not math.isfinite(value):
                errors.append(f"{path}: number must be finite, got {value!r}")
                return

    # --- enum -----------------------------------------------------------
    if "enum" in schema:
        options = schema["enum"]
        if isinstance(options, (list, tuple)):
            if not _enum_contains(value, options):
                errors.append(f"{path}: {value!r} is not one of {list(options)!r}")

    # --- format ---------------------------------------------------------
    fmt = schema.get("format")
    if isinstance(fmt, str) and not (value is None and "null" in expected_names):
        if fmt == "email":
            if not isinstance(value, str) or _EMAIL_RE.fullmatch(value) is None:
                errors.append(f"{path}: {value!r} is not a valid email address")
        elif fmt == "uuid":
            if not isinstance(value, str):
                errors.append(f"{path}: {value!r} is not a valid uuid")
            else:
                try:
                    parsed = uuid.UUID(value)
                except (ValueError, AttributeError, TypeError):
                    errors.append(f"{path}: {value!r} is not a valid uuid")
                else:
                    # Canonical hyphenated form only (case-insensitive):
                    # brace/urn/no-hyphen spellings that uuid.UUID would
                    # otherwise accept are rejected here.
                    if str(parsed) != value.lower():
                        errors.append(
                            f"{path}: {value!r} is not a canonical "
                            "hyphenated uuid"
                        )
        # Unknown formats (token, date-time, ...) impose no extra rule
        # beyond the declared type.

    # --- combinators -----------------------------------------------------
    any_of = schema.get("anyOf")
    if isinstance(any_of, (list, tuple)) and any_of:
        if not any(
            _branch_valid(
                path, value, branch, root, _ref_seen, _ref_depth, _depth + 1
            )
            for branch in any_of
        ):
            errors.append(f"{path}: value does not match any 'anyOf' schema")
    one_of = schema.get("oneOf")
    if isinstance(one_of, (list, tuple)) and one_of:
        matches = sum(
            1
            for branch in one_of
            if _branch_valid(
                path, value, branch, root, _ref_seen, _ref_depth, _depth + 1
            )
        )
        if matches != 1:
            errors.append(
                f"{path}: value must match exactly one 'oneOf' schema "
                f"(matched {matches})"
            )
    all_of = schema.get("allOf")
    if isinstance(all_of, (list, tuple)) and all_of:
        for branch in all_of:
            _validate_value(
                path,
                value,
                branch,
                errors,
                root=root,
                _ref_seen=_ref_seen,
                _ref_depth=_ref_depth,
                _depth=_depth + 1,
            )

    # --- object structure ----------------------------------------------
    if isinstance(value, dict):
        required = schema.get("required")
        if isinstance(required, (list, tuple)):
            for name in required:
                if name not in value:
                    errors.append(f"{path}: missing required property {name!r}")

        properties = schema.get("properties")
        if isinstance(properties, dict):
            for name, subschema in properties.items():
                if name in value:
                    _validate_value(
                        f"{path}.{name}",
                        value[name],
                        subschema,
                        errors,
                        root=root,
                        _ref_seen=_ref_seen,
                        _ref_depth=_ref_depth,
                        _depth=_depth + 1,
                    )

        if "additionalProperties" in schema:
            additional = schema["additionalProperties"]
            allowed = set(properties) if isinstance(properties, dict) else set()
            if additional is False:
                for key in value:
                    if key not in allowed:
                        errors.append(
                            f"{path}: unknown property {key!r} "
                            "(additionalProperties=false)"
                        )
            elif isinstance(additional, dict):
                for key, item in value.items():
                    if key not in allowed:
                        _validate_value(
                            f"{path}.{key}",
                            item,
                            additional,
                            errors,
                            root=root,
                            _ref_seen=_ref_seen,
                            _ref_depth=_ref_depth,
                            _depth=_depth + 1,
                        )

    # --- array structure -------------------------------------------------
    if isinstance(value, list):
        items = schema.get("items")
        if isinstance(items, (list, tuple)):
            for index, subschema in enumerate(items):
                if index < len(value):
                    _validate_value(
                        f"{path}[{index}]",
                        value[index],
                        subschema,
                        errors,
                        root=root,
                        _ref_seen=_ref_seen,
                        _ref_depth=_ref_depth,
                        _depth=_depth + 1,
                    )
        elif items is not None:
            for index, item in enumerate(value):
                _validate_value(
                    f"{path}[{index}]",
                    item,
                    items,
                    errors,
                    root=root,
                    _ref_seen=_ref_seen,
                    _ref_depth=_ref_depth,
                    _depth=_depth + 1,
                )


def validate_tool_arguments(schema: dict, arguments: dict) -> SchemaValidationResult:
    """Validate ``arguments`` against a JSON-Schema-shaped ``schema``.

    Returns a frozen :class:`SchemaValidationResult`; ``errors`` collects
    every violation found (validation does not stop at the first error
    except for a single value whose declared type already mismatched).
    Non-dict ``arguments`` (or a non-dict ``schema``) is invalid.
    """
    errors: list[str] = []
    if not isinstance(schema, dict):
        errors.append(f"schema must be an object/dict, got {_type_name(schema)}")
        return SchemaValidationResult(valid=False, errors=tuple(errors))
    if not isinstance(arguments, dict):
        errors.append(
            f"arguments must be an object/dict, got {_type_name(arguments)}"
        )
        return SchemaValidationResult(valid=False, errors=tuple(errors))

    _validate_value("$", arguments, schema, errors, root=schema)
    return SchemaValidationResult(valid=not errors, errors=tuple(errors))