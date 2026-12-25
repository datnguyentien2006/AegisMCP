"""Incremental OpenAI/Anthropic SSE egress guard (Phase 6).

Chunk-by-chunk inspection with a bounded overlap carry-buffer: confirmed
safe text is emitted immediately (low TTFT), while a trailing window is
retained so a secret, obfuscated leak or beacon split across arbitrary
2-5 character delta frames is still detected before any of its bytes are
released.

The guard is deliberately engine-agnostic: the caller injects
``inspect_text(text) -> (blocked, reason_code)`` (the engine's L4 check).
On detection it never emits the offending bytes; it emits a redacted,
provider-compatible notice plus a clean termination frame.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

SSEFormat = Literal["openai", "anthropic"]

DEFAULT_BLOCK_NOTICE = "[BLOCKED BY AEGISMCP EGRESS GUARD]"
_DEFAULT_OVERLAP = 160
_DEFAULT_MAX_BUFFER = 8192

# A trailing incomplete construct (URL, markdown link/image target, HTML tag)
# is not judged until it is complete; it stays inside the carry window.
_INCOMPLETE_TAIL = re.compile(
    r"(!?\[[^\]]*\]\([^)\s]*|https?://[^\s)]*|<[^>]*)$"
)


@dataclass(frozen=True)
class SSEGuardEvent:
    """Frames to emit for one fed chunk (or flush)."""

    frames: tuple[str, ...] = ()
    blocked: bool = False
    finished: bool = False
    reason_code: str = ""
    emitted_chars: int = 0
    buffered_chars: int = 0


def _compact(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def _data_frame(payload: dict[str, Any]) -> str:
    return f"data: {_compact(payload)}\n\n"


def _event_frame(event: str, payload: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {_compact(payload)}\n\n"


# String fields that can carry model-visible (or signature/citation)
# text in a delta and therefore must be inspected before release.
_TEXT_FIELD_KEYS = frozenset(
    {
        "text",
        "thinking",
        "content",
        "partial_json",
        "signature",
        "refusal",
        "value",
        "citation_text",
        "cited_text",
        "document_title",
    }
)


def _collect_text_fields(value: Any, out: list[str] | None = None) -> list[str]:
    """Collect textual field values from a delta-like structure."""
    if out is None:
        out = []
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _TEXT_FIELD_KEYS and isinstance(item, str) and item:
                out.append(item)
            elif isinstance(item, (dict, list)):
                _collect_text_fields(item, out)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item:
                out.append(item)
            elif isinstance(item, (dict, list)):
                _collect_text_fields(item, out)
    return out


def _openai_content_texts(content: Any) -> list[str]:
    """Text parts of an OpenAI delta content (str or list-form parts)."""
    if isinstance(content, str):
        return [content] if content else []
    if isinstance(content, list):
        texts: list[str] = []
        for part in content:
            if isinstance(part, str) and part:
                texts.append(part)
            elif isinstance(part, dict):
                texts.extend(_collect_text_fields(part))
            elif isinstance(part, list):
                texts.extend(_openai_content_texts(part))
        return texts
    if isinstance(content, dict):
        return _collect_text_fields(content)
    return []


class IncrementalSSEGuard:
    """Bounded, incremental SSE inspector for OpenAI and Anthropic streams."""

    def __init__(
        self,
        *,
        inspect_text: Callable[[str], tuple[bool, str]],
        format: SSEFormat = "openai",
        overlap_chars: int = _DEFAULT_OVERLAP,
        max_buffer_chars: int = _DEFAULT_MAX_BUFFER,
        block_notice: str = DEFAULT_BLOCK_NOTICE,
        sanitize_text: Callable[[str], str] | None = None,
        allow_sanitized_malformed_sse: bool = False,
        fail_closed_on_malformed: bool = True,
    ) -> None:
        if format not in ("openai", "anthropic"):
            raise ValueError(f"unknown SSE format {format!r}")
        if overlap_chars < 0:
            raise ValueError("overlap_chars must be >= 0")
        self.format = format
        self.inspect_text = inspect_text
        self.overlap_chars = int(overlap_chars)
        self.max_buffer_chars = int(max_buffer_chars)
        self.block_notice = block_notice
        self.sanitize_text = sanitize_text
        self.allow_sanitized_malformed_sse = bool(allow_sanitized_malformed_sse)
        self.fail_closed_on_malformed = bool(fail_closed_on_malformed)
        self._raw_tail = ""
        self._pending = ""
        self._recent = ""
        # Rolling tail of recently emitted sanitized malformed text,
        # mirroring _recent, so a secret split across two sanitized
        # malformed frames is inspected as one combined window.
        self._malformed_carry = ""
        self._blocked = False
        self._done = False
        self._reason = ""
        self._emitted_chars = 0
        self._tool_slots: dict[int, dict[str, str]] = {}
        self._openai_started = False
        self._anthropic_tool_index: int | None = None

    # -- public API ---------------------------------------------------------
    @property
    def blocked(self) -> bool:
        return self._blocked

    def feed(self, chunk: str) -> SSEGuardEvent:
        """Consume one raw chunk of the upstream SSE stream."""
        if self._done:
            return self._event()
        self._raw_tail += str(chunk)
        frames: list[str] = []
        while "\n\n" in self._raw_tail:
            raw_frame, self._raw_tail = self._raw_tail.split("\n\n", 1)
            frames.extend(self._handle_frame(raw_frame))
            if self._done:
                self._raw_tail = ""
                break
        return self._event(frames)

    def flush(self) -> SSEGuardEvent:
        """End of stream: inspect and release the remaining carry window."""
        if self._done:
            return self._event()
        blocked, reason = self._inspect_window(final=True)
        if blocked:
            return self._event(self._abort(reason))
        frames: list[str] = []
        if self._pending:
            frames.append(self._text_frame(self._pending))
            self._emitted_chars += len(self._pending)
            self._pending = ""
        self._done = True
        return self._event(frames)

    # -- frame handling -----------------------------------------------------
    def _try_inspect(self, text: str) -> tuple[bool, str]:
        try:
            blocked, reason = self.inspect_text(text)
        except Exception:
            return (True, "L4_EGRESS_BLOCKED")
        return (bool(blocked), str(reason or ""))

    def _passthrough_inspected(self, raw_frame: str) -> list[str]:
        """Release a raw frame only after inspecting its text.

        The inspection window includes the rolling emitted-text carry
        and any unemitted pending text, mirroring ``_consume_text``.
        """
        blocked, reason = self._try_inspect(
            self._recent + self._pending + raw_frame
        )
        if blocked:
            return self._abort(reason or "L4_EGRESS_BLOCKED")
        return [raw_frame + "\n\n"]

    def _inspect_fragments(self, texts: list[str]) -> tuple[bool, str]:
        """Inspect extracted delta texts against the rolling carry.

        On a clean verdict the fragments join the carry so a secret
        split across consecutive fragment frames is still detected.
        """
        joined = "".join(texts)
        window = self._recent + joined
        blocked, reason = self._try_inspect(window)
        if blocked:
            return (True, reason)
        if self.overlap_chars > 0:
            self._recent = window[-self.overlap_chars:]
        else:
            self._recent = ""
        return (False, "")

    def _data_string_values(self, data: str) -> str:
        """Concatenated string values of a JSON payload (or raw data)."""
        try:
            obj = json.loads(data)
        except Exception:
            return data
        parts: list[str] = []

        def _walk(value: Any) -> None:
            if isinstance(value, str):
                parts.append(value)
            elif isinstance(value, dict):
                for item in value.values():
                    _walk(item)
            elif isinstance(value, list):
                for item in value:
                    _walk(item)

        _walk(obj)
        return "".join(parts) if parts else data

    def _update_malformed_carry(self, text: str) -> None:
        if self.overlap_chars > 0:
            self._malformed_carry = (self._malformed_carry + text)[
                -self.overlap_chars:
            ]
        else:
            self._malformed_carry = ""

    def _handle_frame(self, raw_frame: str) -> list[str]:
        event_name = ""
        data_lines: list[str] = []
        for line in raw_frame.splitlines():
            if line.startswith("event:"):
                event_name = line[len("event:"):].strip()
            elif line.startswith("data:"):
                data_lines.append(line[len("data:"):].lstrip())
        if not data_lines:
            if not raw_frame.strip():
                return []
            # No-data frames can still smuggle data-like payloads in
            # comment/event lines; inspect before any passthrough.
            return self._passthrough_inspected(raw_frame)
        data = "\n".join(data_lines)
        if data.strip() == "[DONE]":
            return self._finish_openai()
        try:
            obj = json.loads(data)
        except Exception:
            return self._handle_malformed(raw_frame, data)
        if not isinstance(obj, dict):
            return self._handle_malformed(raw_frame, data)
        if self.format == "openai":
            return self._handle_openai(obj, raw_frame, data)
        return self._handle_anthropic(obj, event_name, raw_frame)

    def _handle_malformed(
        self, raw_frame: str, data: str, *, missing_choices: bool = False
    ) -> list[str]:
        """Fail-closed slow path for frames that cannot be parsed safely.

        The raw frame is inspected before anything is released. Malformed
        JSON and non-object JSON are never passed through under the
        default (fail-closed) configuration; a missing-``choices`` object
        is passed through only when the inspector clears its serialized
        data text.
        """
        if not self.fail_closed_on_malformed:
            return [raw_frame + "\n\n"]
        try:
            blocked, _reason = self.inspect_text(raw_frame)
        except Exception:
            blocked = True
        if missing_choices:
            if not blocked:
                blocked, _reason = self._try_inspect(data)
            text_values = self._data_string_values(data)
            if not blocked:
                # Carry inspection: a secret split across consecutive
                # missing-choices frames must abort on the later frame.
                # The carry holds extracted string values so JSON syntax
                # between frames cannot hide the seam.
                blocked, _reason = self._try_inspect(
                    self._malformed_carry + text_values
                )
            if not blocked:
                self._update_malformed_carry(text_values)
                return [raw_frame + "\n\n"]
            return self._abort("L4_MALFORMED_SSE_BLOCKED")
        if self.allow_sanitized_malformed_sse and self.sanitize_text is not None:
            try:
                sanitized = self.sanitize_text(data)
            except Exception:
                return self._abort("L4_MALFORMED_SSE_BLOCKED")
            if not isinstance(sanitized, str):
                sanitized = str(sanitized)
            # Inspect carry + this frame's sanitized text as one window
            # so a canary split across malformed frames aborts here and
            # is never reassembled in emitted output.
            still_blocked, _reason = self._try_inspect(
                self._malformed_carry + sanitized
            )
            if still_blocked:
                return self._abort("L4_MALFORMED_SSE_BLOCKED")
            self._update_malformed_carry(sanitized)
            self._reason = "L4_MALFORMED_SSE_SANITIZED"
            frames = [self._text_frame(sanitized)]
            self._emitted_chars += len(sanitized)
            frames.append(
                _event_frame(
                    "warning",
                    {
                        "type": "warning",
                        "reason_code": "L4_MALFORMED_SSE_SANITIZED",
                    },
                )
            )
            return frames
        return self._abort("L4_MALFORMED_SSE_BLOCKED")

    def _handle_openai(
        self, obj: dict[str, Any], raw_frame: str, data: str = ""
    ) -> list[str]:
        choices = obj.get("choices")
        if not isinstance(choices, list):
            return self._handle_malformed(
                raw_frame, data or _compact(obj), missing_choices=True
            )
        frames: list[str] = []
        content_seen = False
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            delta = delta if isinstance(delta, dict) else {}
            content = delta.get("content")
            # Route list-form content parts (and refusal text) through
            # the carry-buffered consumer; a list-form payload must
            # never fall through to raw passthrough while unchecked.
            text_parts = _openai_content_texts(content)
            refusal = delta.get("refusal")
            if isinstance(refusal, str) and refusal:
                text_parts.append(refusal)
            if text_parts:
                content_seen = True
                for part in text_parts:
                    frames.extend(self._consume_text(part))
                    if self._done:
                        return frames
            tool_calls = delta.get("tool_calls")
            if isinstance(tool_calls, list):
                content_seen = True
                self._buffer_openai_tool_calls(tool_calls)
            if choice.get("finish_reason"):
                content_seen = True
                released = self._release_openai_tool_calls()
                frames.extend(released)
                if self._done:
                    return frames
                frames.append(
                    _data_frame(
                        {
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {},
                                    "finish_reason": choice.get("finish_reason"),
                                }
                            ]
                        }
                    )
                )
        if not content_seen:
            return self._passthrough_inspected(raw_frame)
        return frames

    def _handle_anthropic(
        self, obj: dict[str, Any], event_name: str, raw_frame: str
    ) -> list[str]:
        event_type = str(obj.get("type") or event_name or "")
        if event_type == "content_block_delta":
            delta = obj.get("delta")
            delta = delta if isinstance(delta, dict) else {}
            delta_type = str(delta.get("type") or "")
            if delta_type == "text_delta":
                return self._consume_text(str(delta.get("text") or ""))
            if delta_type == "input_json_delta":
                index = int(obj.get("index") or 0)
                slot = self._tool_slots.setdefault(index, {"id": "", "name": "", "arguments": ""})
                slot["arguments"] += str(delta.get("partial_json") or "")
                return []
            if delta_type == "signature_delta":
                # Opaque signature material: inspect it, release nothing.
                texts = _collect_text_fields(delta)
                if texts:
                    blocked, reason = self._inspect_fragments(texts)
                    if blocked:
                        return self._abort(reason or "L4_EGRESS_BLOCKED")
                return []
            if delta_type == "citations_delta":
                # Citation payloads are metadata, not assistant text:
                # inspect any textual fields and suppress the frame.
                texts = _collect_text_fields(delta)
                if texts:
                    blocked, reason = self._inspect_fragments(texts)
                    if blocked:
                        return self._abort(reason or "L4_EGRESS_BLOCKED")
                return []
            # thinking_delta and every future/unknown delta type: any
            # textual field goes through the carry-buffered consumer so
            # a split canary is caught; never release the raw frame.
            texts = _collect_text_fields(delta)
            if texts:
                frames: list[str] = []
                for text in texts:
                    frames.extend(self._consume_text(text))
                    if self._done:
                        return frames
                return frames
        if event_type == "content_block_start":
            block = obj.get("content_block")
            if isinstance(block, dict) and block.get("type") == "tool_use":
                index = int(obj.get("index") or 0)
                self._tool_slots[index] = {
                    "id": str(block.get("id") or ""),
                    "name": str(block.get("name") or ""),
                    "arguments": "",
                }
        if event_type == "content_block_stop":
            index = int(obj.get("index") or 0)
            return self._release_anthropic_tool(index, raw_frame)
        if event_type == "message_delta":
            frames = self._release_all_anthropic()
            if self._done:
                return frames
            blocked, reason = self._try_inspect(
                self._recent + self._pending + raw_frame
            )
            if blocked:
                return frames + self._abort(reason or "L4_EGRESS_BLOCKED")
            frames.append(raw_frame + "\n\n")
            return frames
        if event_type == "message_stop":
            return self._finish_anthropic(raw_frame)
        return self._passthrough_inspected(raw_frame)

    # -- text carry buffer --------------------------------------------------
    def _inspect_window(self, *, final: bool = False) -> tuple[bool, str]:
        window = (self._recent + self._pending)[-self.max_buffer_chars:]
        if not final:
            window = _INCOMPLETE_TAIL.sub("", window)
        if not window:
            return (False, "")
        return self.inspect_text(window)

    def _consume_text(self, delta: str) -> list[str]:
        if not delta:
            return []
        self._pending += delta
        blocked, reason = self._inspect_window()
        if blocked:
            return self._abort(reason)
        if len(self._pending) > self.max_buffer_chars:
            return self._abort("SSE_CARRY_BUFFER_OVERFLOW")
        frames: list[str] = []
        while len(self._pending) > self.overlap_chars:
            safe_len = len(self._pending) - self.overlap_chars
            safe = self._pending[:safe_len]
            self._pending = self._pending[safe_len:]
            self._recent = (self._recent + safe)[-self.overlap_chars:]
            frames.append(self._text_frame(safe))
            self._emitted_chars += len(safe)
        return frames

    # -- tool-call deltas ---------------------------------------------------
    def _buffer_openai_tool_calls(self, tool_calls: list[Any]) -> None:
        for item in tool_calls:
            if not isinstance(item, dict):
                continue
            index = int(item.get("index") or 0)
            slot = self._tool_slots.setdefault(
                index, {"id": "", "name": "", "arguments": ""}
            )
            if item.get("id"):
                slot["id"] = str(item["id"])
            function = item.get("function")
            if isinstance(function, dict):
                if function.get("name"):
                    slot["name"] = str(function["name"])
                if isinstance(function.get("arguments"), str):
                    slot["arguments"] += function["arguments"]

    def _release_openai_tool_calls(self) -> list[str]:
        frames: list[str] = []
        for index in sorted(self._tool_slots):
            slot = self._tool_slots[index]
            blocked, reason = self.inspect_text(slot["arguments"])
            if blocked:
                return self._abort(reason)
            frames.append(
                _data_frame(
                    {
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": index,
                                            "id": slot["id"],
                                            "type": "function",
                                            "function": {
                                                "name": slot["name"],
                                                "arguments": slot["arguments"],
                                            },
                                        }
                                    ]
                                },
                                "finish_reason": None,
                            }
                        ]
                    }
                )
            )
        self._tool_slots = {}
        return frames

    def _release_anthropic_tool(self, index: int, raw_frame: str) -> list[str]:
        slot = self._tool_slots.pop(index, None)
        if slot is None:
            return self._passthrough_inspected(raw_frame)
        blocked, reason = self.inspect_text(slot["arguments"])
        if blocked:
            return self._abort(reason)
        blocked, reason = self._try_inspect(
            self._recent + self._pending + raw_frame
        )
        if blocked:
            return self._abort(reason or "L4_EGRESS_BLOCKED")
        frames = [
            _event_frame(
                "content_block_delta",
                {
                    "type": "content_block_delta",
                    "index": index,
                    "delta": {
                        "type": "input_json_delta",
                        "partial_json": slot["arguments"],
                    },
                },
            )
        ]
        frames.append(raw_frame + "\n\n")
        return frames

    def _release_all_anthropic(self) -> list[str]:
        frames: list[str] = []
        for index in sorted(self._tool_slots):
            slot = self._tool_slots.pop(index)
            blocked, reason = self.inspect_text(slot["arguments"])
            if blocked:
                return self._abort(reason)
            frames.append(
                _event_frame(
                    "content_block_delta",
                    {
                        "type": "content_block_delta",
                        "index": index,
                        "delta": {
                            "type": "input_json_delta",
                            "partial_json": slot["arguments"],
                        },
                    },
                )
            )
        return frames

    # -- termination --------------------------------------------------------
    def _finish_openai(self) -> list[str]:
        blocked, reason = self._inspect_window(final=True)
        if blocked:
            return self._abort(reason)
        frames: list[str] = []
        if self._pending:
            frames.append(self._text_frame(self._pending))
            self._emitted_chars += len(self._pending)
            self._pending = ""
        frames.extend(self._release_openai_tool_calls())
        if self._done:
            return frames
        frames.append("data: [DONE]\n\n")
        self._done = True
        return frames

    def _finish_anthropic(self, raw_frame: str) -> list[str]:
        blocked, reason = self._inspect_window(final=True)
        if blocked:
            return self._abort(reason)
        frames: list[str] = []
        if self._pending:
            frames.append(self._text_frame(self._pending))
            self._emitted_chars += len(self._pending)
            self._pending = ""
        frames.extend(self._release_all_anthropic())
        if self._done:
            return frames
        blocked, reason = self._try_inspect(self._recent + raw_frame)
        if blocked:
            return frames + self._abort(reason or "L4_EGRESS_BLOCKED")
        frames.append(raw_frame + "\n\n")
        self._done = True
        return frames

    def _abort(self, reason: str) -> list[str]:
        self._blocked = True
        self._done = True
        self._reason = reason or "L4_EGRESS_BLOCKED"
        self._pending = ""
        self._tool_slots = {}
        frames = [self._text_frame(self.block_notice)]
        if self.format == "openai":
            frames.append(
                _data_frame(
                    {
                        "choices": [
                            {"index": 0, "delta": {}, "finish_reason": "stop"}
                        ]
                    }
                )
            )
            frames.append("data: [DONE]\n\n")
        else:
            frames.append(
                _event_frame(
                    "message_delta",
                    {
                        "type": "message_delta",
                        "delta": {"stop_reason": "end_turn"},
                    },
                )
            )
            frames.append(_event_frame("message_stop", {"type": "message_stop"}))
        return frames

    # -- frame builders -----------------------------------------------------
    def _text_frame(self, text: str) -> str:
        if self.format == "openai":
            return _data_frame(
                {
                    "id": "aegis-guard",
                    "object": "chat.completion.chunk",
                    "created": 0,
                    "model": "aegis-guard",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": text},
                            "finish_reason": None,
                        }
                    ],
                }
            )
        return _event_frame(
            "content_block_delta",
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": text},
            },
        )

    def _event(self, frames: list[str] | None = None) -> SSEGuardEvent:
        return SSEGuardEvent(
            frames=tuple(frames or ()),
            blocked=self._blocked,
            finished=self._done,
            reason_code=self._reason,
            emitted_chars=self._emitted_chars,
            buffered_chars=len(self._pending),
        )


__all__ = [
    "DEFAULT_BLOCK_NOTICE",
    "IncrementalSSEGuard",
    "SSEGuardEvent",
]
