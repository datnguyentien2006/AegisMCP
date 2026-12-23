"""Layer 2 hybrid vault: deterministic handles + field-guided surrogates.

Two cooperating mechanisms:

- **Opaque vault (always on):** credentials of length >= 8 are replaced by
  *deterministic sequential* handles (``<AEGIS_SEC_01>`` ...) so identical
  prefixes stay byte-identical for KV prefix caching. Re-vaulting the same
  raw value in a session returns its existing handle (idempotent).
- **Field-guided format-preserving vault:** only field names declared in
  the policy ``data_classification`` block are transformed, preserving the
  JSON type and character classes (digits stay digits, emails stay valid
  emails, ints stay ints). This is what lets short secrets (OTP/PIN/CVV)
  and PII (SSN/IBAN/salary) be protected without ever touching ordinary
  business values.

Raw values live only in the session vault; restoration is authorised
strictly by the ``(server, tool)`` binding recorded at vaulting time.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from aegismcp.core.models import (
    Confidentiality,
    DataClassificationRule,
    EnterprisePolicyConfig,
    Integrity,
    Provenance,
    SecurityLabel,
    SessionSecurityState,
    SourceType,
    VaultEntry,
)

ClassificationMode = Literal[
    "short_secret_numeric",
    "pii_email",
    "pii_identifier",
    "pii_numeric_int",
    "pii_numeric_float",
]

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
_LOWER_DIGITS = "0123456789"


def _digest(seed: bytes, label: str) -> bytes:
    return hmac.new(seed, label.encode("utf-8"), hashlib.sha256).digest()


def _digits_from(digest: bytes, length: int) -> str:
    stream = (digest * ((length // len(digest)) + 2))
    return "".join(str(byte % 10) for byte in stream[:length])


_FORMAT_TO_MODE: dict[str, ClassificationMode] = {
    "integer": "pii_numeric_int",
    "float": "pii_numeric_float",
    "email": "pii_email",
    "uuid": "pii_identifier",
    "token": "pii_identifier",
}


@dataclass
class HybridVaultResult:
    """Outcome of one hybrid-vault application."""

    payload: Any
    handles: list[str] = field(default_factory=list)
    fields: list[str] = field(default_factory=list)
    tokens_saved: int = 0


class HybridVault:
    """Deterministic per-session vault with field-guided surrogates."""

    def __init__(
        self,
        policy: EnterprisePolicyConfig | None = None,
        *,
        key: bytes | None = None,
    ) -> None:
        self._rules: tuple[DataClassificationRule, ...] = (
            tuple(policy.data_classification) if policy is not None else ()
        )
        self._key = key or b"aegismcp-hybrid-vault-default-key"

    # -- rule matching -------------------------------------------------------

    def matching_rule(
        self, field_name: str, *, server_id: str = "", tool_name: str = ""
    ) -> DataClassificationRule | None:
        for rule in self._rules:
            if not fnmatch.fnmatchcase(field_name, rule.field_pattern):
                continue
            if rule.server_id not in ("*", server_id):
                continue
            if rule.tool_name not in ("*", tool_name):
                continue
            return rule
        return None

    # -- deterministic sequential handles ------------------------------------

    def _next_handle(self, session: SessionSecurityState, prefix: str) -> str:
        existing = sum(1 for handle in session.vault if handle.startswith(f"<{prefix}_"))
        return f"<{prefix}_{existing + 1:02d}>"

    def vault_opaque(
        self,
        session: SessionSecurityState,
        raw: str,
        *,
        server_id: str,
        allowed_sinks: Iterable[str] = (),
        label: SecurityLabel | None = None,
        is_short_secret: bool = False,
        prefix: str = "AEGIS_SEC",
        handle: str | None = None,
    ) -> VaultEntry:
        """Vault one raw value; idempotent per session (same raw -> handle)."""
        for entry in session.vault.values():
            if hmac.compare_digest(entry.raw_value, raw):
                return entry
        if handle is None:
            handle = self._next_handle(session, prefix)
        elif handle in session.vault:
            return session.vault[handle]
        session.vault_seq += 1
        entry = VaultEntry(
            handle=handle,
            raw_value=raw,
            label=label
            or SecurityLabel(
                confidentiality=Confidentiality.SECRET,
                integrity=Integrity.UNTRUSTED_EXTERNAL,
            ),
            provenance=Provenance(
                source_type=SourceType.MCP_TOOL,
                server_id=server_id,
                tool_name="hybrid_vault",
                turn_id=session.current_turn,
            ),
            allowed_sinks=frozenset(str(s) for s in allowed_sinks),
            created_turn=session.current_turn,
        )
        session.vault[handle] = entry
        return entry

    # -- format-preserving surrogates ----------------------------------------

    def surrogate(self, raw: Any, mode: ClassificationMode, *, ordinal: int = 1) -> Any:
        """Deterministic format-preserving surrogate for a classified value."""
        seed = _digest(self._key, f"{mode}:{raw!r}")
        if mode == "short_secret_numeric":
            text = str(raw)
            return _digits_from(seed, len(text))
        if mode == "pii_email":
            return f"aegis.pii.{ordinal:02d}@vault.local"
        if mode == "pii_identifier":
            text = str(raw)
            out = []
            for index, ch in enumerate(text):
                if ch.isdigit():
                    out.append(str(seed[index % len(seed)] % 10))
                elif ch.isalpha():
                    base = _ALPHA if ch.islower() else _ALPHA.upper()
                    out.append(base[seed[index % len(seed)] % 26])
                else:
                    out.append(ch)
            return "".join(out)
        if mode == "pii_numeric_int":
            return 100000 + int.from_bytes(seed[:4], "big") % 900000
        if mode == "pii_numeric_float":
            decimals = len(str(raw).split(".")[1]) if "." in str(raw) else 2
            base = 100000 + int.from_bytes(seed[:4], "big") % 900000
            return round(base / (10**decimals), decimals)
        raise ValueError(f"unknown classification mode {mode!r}")

    # -- recursive application ----------------------------------------------

    def apply(
        self,
        session: SessionSecurityState,
        payload: Any,
        *,
        server_id: str,
        tool_name: str,
        rule: Any = None,
    ) -> HybridVaultResult:
        """Recursively surrogate classified fields in a JSON-like payload.

        Field sources are the policy ``data_classification`` rules plus, for
        ``v2_hybrid`` tool calls, the tool rule's own ``output_vault_fields``
        bridged through ``output_vault_formats`` (so ``salary: integer`` is
        protected instead of skipped like V1's opaque-only vault does).
        """
        declared: dict[str, ClassificationMode] = {}
        formats = getattr(rule, "output_vault_formats", None) or {}
        for field_name in getattr(rule, "output_vault_fields", ()) or ():
            raw_format = formats.get(field_name, "token")
            format_name = str(getattr(raw_format, "value", raw_format))
            declared[str(field_name)] = _FORMAT_TO_MODE.get(
                format_name, "pii_identifier"
            )
        result = HybridVaultResult(payload=payload)
        ordinal = 0

        def walk(value: Any) -> Any:
            nonlocal ordinal
            if isinstance(value, Mapping):
                out = {}
                for key, item in value.items():
                    rule_hit = (
                        self.matching_rule(
                            str(key), server_id=server_id, tool_name=tool_name
                        )
                        if isinstance(key, str)
                        else None
                    )
                    mode: ClassificationMode | None = None
                    if rule_hit is not None:
                        mode = rule_hit.mode
                    elif isinstance(key, str) and key in declared:
                        mode = declared[key]
                    if (
                        mode is not None
                        and isinstance(item, (str, int, float))
                        and not isinstance(item, bool)
                    ):
                        ordinal += 1
                        surrogated = self.surrogate(
                            item, mode, ordinal=ordinal
                        )
                        entry = self.vault_opaque(
                            session,
                            str(item),
                            server_id=server_id,
                            allowed_sinks=(f"{server_id}:{tool_name}",),
                            is_short_secret=mode == "short_secret_numeric",
                            prefix=(
                                "AEGIS_PII"
                                if mode.startswith("pii")
                                else "AEGIS_SEC"
                            ),
                            handle=str(surrogated),
                        )
                        result.handles.append(entry.handle)
                        result.fields.append(str(key))
                        result.tokens_saved += max(
                            0,
                            len(str(item)) - len(str(surrogated)),
                        )
                        out[key] = surrogated
                    else:
                        out[key] = walk(item)
                return out
            if isinstance(value, list):
                return [walk(item) for item in value]
            return value

        result.payload = walk(payload)
        return result

    def restore(
        self,
        session: SessionSecurityState,
        payload: Any,
        *,
        server_id: str,
        tool_name: str,
    ) -> Any:
        """Restore raw values only for the authorised bound sink.

        Opaque ``<AEGIS_...>`` handles are replaced as substrings; formatted
        surrogates (PII/short secrets) restore only on exact whole-value match
        so a coincidental digit run elsewhere is never rewritten.
        """
        sink = f"{server_id}:{tool_name}"
        authorized = [
            entry
            for entry in session.vault.values()
            if not entry.allowed_sinks or sink in entry.allowed_sinks
        ]
        if not authorized:
            return payload
        opaque = {
            entry.handle: entry.raw_value
            for entry in authorized
            if entry.handle.startswith("<AEGIS")
        }
        exact = {
            entry.handle: entry.raw_value
            for entry in authorized
            if not entry.handle.startswith("<AEGIS")
        }

        def coerce(raw: str, template: Any) -> Any:
            if isinstance(template, bool):
                return raw
            if isinstance(template, int):
                try:
                    return int(raw)
                except ValueError:
                    return raw
            if isinstance(template, float):
                try:
                    return float(raw)
                except ValueError:
                    return raw
            return raw

        def walk(value: Any) -> Any:
            if isinstance(value, str):
                if value in exact:
                    return coerce(exact[value], value)
                for handle, raw in opaque.items():
                    if handle in value:
                        value = value.replace(handle, raw)
                return value
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if str(value) in exact:
                    return coerce(exact[str(value)], value)
                return value
            if isinstance(value, Mapping):
                return {k: walk(v) for k, v in value.items()}
            if isinstance(value, list):
                return [walk(v) for v in value]
            return value

        return walk(payload)

    @staticmethod
    def vault_tokens_saved(
        raw_text: str, handle: str, counter: Any | None = None
    ) -> int:
        """Tokens saved by replacing ``raw_text`` with ``handle``.

        When a FinOps ledger is supplied, the saving is recorded there
        (never the raw text).
        """
        from aegismcp.telemetry.finops_ledger import count_text_tokens

        raw_tokens, _ = count_text_tokens(raw_text)
        handle_tokens, _ = count_text_tokens(handle)
        saved = max(0, raw_tokens - handle_tokens)
        if counter is not None and hasattr(counter, "record_vault_tokens_saved"):
            counter.record_vault_tokens_saved(saved)
        return saved


def short_secret_values(session: SessionSecurityState) -> list[str]:
    """Raw values of vaulted short secrets (for L4 external-sink checks)."""
    return [
        entry.raw_value
        for entry in session.vault.values()
        if 3 <= len(entry.raw_value) <= 7
    ]


def long_secret_values(session: SessionSecurityState) -> list[str]:
    """Raw values of vaulted secrets of length >= 8 (for L4 checks)."""
    return [
        entry.raw_value
        for entry in session.vault.values()
        if len(entry.raw_value) >= 8
    ]
