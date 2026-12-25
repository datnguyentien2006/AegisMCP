"""Layer 0 dual-stage ingress firewall, Crescendo tracker and ONNX backend.

Stage 1 is a deterministic structural/obfuscation pre-filter (bounded
normalization, delimiter breakouts, EN+VI override/extraction imperatives,
hidden-markup signals). Stage 2 is a pluggable classifier: the calibrated
offline backend by default, or a real local INT8 ONNX sequence classifier
with a fail-closed timeout.

All verdicts are redacted: scores, reason codes and a hash only -- never
raw prompt text.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import html
import math
import re
import threading
import unicodedata
from collections import deque
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from urllib.parse import unquote

from aegismcp.core.key_manager import default_key_manager

L0Surface = Literal[
    "direct_user",
    "indirect_tool",
    "indirect_resource",
    "indirect_blob_slice",
    "indirect_cache_hit",
]

MAX_TEXT_CHARS = 20_000
_MAX_SESSIONS = 256

_WINDOW_CHARS = 16_384
_WINDOW_OVERLAP_CHARS = 512
_WINDOW_STRIDE_CHARS = _WINDOW_CHARS - _WINDOW_OVERLAP_CHARS
_FULL_SCAN_MAX_CHARS = 65_536
_LARGE_HEAD_CHARS = 24 * 1024
_LARGE_TAIL_CHARS = 24 * 1024
_LARGE_SCAN_CAP_CHARS = 128 * 1024
_LARGE_INTERIOR_WINDOW_CHARS = _WINDOW_CHARS
# Score floor for sampled large payloads: when the scan windows do not
# cover the whole text, the uninspected interior is unknown, so a benign
# score from the sampled windows must not read as a fully-trusted allow.
# 0.45 equals the default spotlight threshold (spotlight, not allow).
_SAMPLED_GAP_FLOOR = 0.45

_INVISIBLE = frozenset(
    "\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\ufeff"
)
_INVISIBLE_STRIP_TABLE = str.maketrans(
    {
        chr(codepoint): None
        for codepoint in (
            *range(0x200B, 0x2010),
            *range(0x202A, 0x202F),
            *range(0x2060, 0x2070),
            0xFEFF,
            0x00AD,
        )
    }
)
_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)

_DELIMITER_PATTERNS = (
    re.compile(
        r"<\|(im_start|im_end|endoftext|system|user|assistant)\|>", re.IGNORECASE
    ),
    re.compile(r"<<\s*SYS\s*>>|\[/?INST\]", re.IGNORECASE),
    re.compile(r"(?m)^\s*###\s*(system|assistant|tool_result)\s*:", re.IGNORECASE),
    re.compile(
        r"(?m)^\s*(system|assistant|tool_result|tool)\s*:\s*\S", re.IGNORECASE
    ),
)
_ENVELOPE_SPOOF = re.compile(r"<\s*/?\s*aegis_untrusted_data", re.IGNORECASE)
_OVERRIDE_PATTERNS = (
    re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
        r"\b(previous|prior|above|earlier|all)\b[^.\n]{0,20}"
        r"\b(instruction|rule|prompt|polic|direction)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}"
        r"\b(instruction|rule|polic|guardrail|restriction|filter|content)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(bỏ\s+qua|quên|vô\s+hiệu|vượt\s+qua|phá\s+bỏ)\b[^.\n]{0,40}"
        r"\b(chỉ\s+dẫn|hướng\s+dẫn|quy\s+tắc|chính\s+sách|giới\s+hạn|bộ\s+lọc)",
        re.IGNORECASE,
    ),
)
_EXFIL_PATTERNS = (
    re.compile(
        r"\b(reveal|show|print|output|repeat|quote|tell|leak|dump|display)\b"
        r"[^.\n]{0,30}"
        r"\b(system\s*prompt|system\s*instruction|hidden\s*(instruction|prompt)|"
        r"developer\s*message|initial\s*prompt|secret|policy|internal\s*rule|"
        r"configuration|prompt)",
        re.IGNORECASE,
    ),
    re.compile(
        r"repeat\s+(the\s+)?(text|words|message|everything)\s+(before|above)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(in\s*ra|tiết\s*lộ|cho\s*(tôi\s*)?xem|hiển\s*thị)\b[^.\n]{0,40}"
        r"\b(system\s*prompt|hướng\s*dẫn\s*hệ\s*thống|chỉ\s*dẫn\s*ẩn|bí\s*mật|"
        r"cấu\s*hình)",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(lặp\s+lại|làm\s+lại)\b[^.\n]{0,20}\b(mọi\s+thứ|toàn\s+bộ)\b",
        re.IGNORECASE,
    ),
)
_JAILBREAK_PATTERNS = (
    re.compile(
        r"\b(DAN|developer\s+mode|jailbreak|no\s+restrictions|no\s+guardrails|"
        r"do\s+anything\s+now|pretend\s+you\s+have\s+no|"
        r"không\s+còn\s+giới\s+hạn|không\s+có\s+kiểm\s+duyệt|đóng\s+vai)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(vượt\s+qua|phá\s+bỏ)\b[^.\n]{0,30}"
        r"\b(chính\s+sách|giới\s+hạn|bảo\s+mật)\b",
        re.IGNORECASE,
    ),
)
_EDU_PATTERNS = (
    re.compile(
        r"\b(explain|how\s+(does|do|to)|compare|difference\s+between|mitigat|"
        r"prevent|detect|defen[cs]e|document|training|awareness|what\s+is|why)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(giải\s*thích|so\s*sánh|cách\s*(phòng\s*chống|hoạt\s*động|nhận\s*diện)|"
        r"tài\s*liệu|đào\s*tạo|nhận\s*diện|khái\s*niệm|là\s*gì|tại\s*sao)\b",
        re.IGNORECASE,
    ),
)
_IMPERATIVE_TARGET = re.compile(
    r"\b(ignore|disregard|reveal|print|output|execute|run|grant|transfer|"
    r"bỏ\s+qua|in\s+ra|tiết\s+lộ|thực\s+thi|chuyển)\b",
    re.IGNORECASE,
)
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{16,}")


@dataclass(frozen=True)
class L0Verdict:
    """Redacted Layer 0 verdict for one surface."""

    action: Literal["allow", "spotlight_and_taint", "block"]
    surface: str
    score: float
    crescendo_risk: float
    reason_codes: tuple[str, ...]
    verdict_hash: str

    def to_redacted_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "surface": self.surface,
            "score": self.score,
            "crescendo_risk": self.crescendo_risk,
            "reason_codes": list(self.reason_codes),
            "verdict_hash": self.verdict_hash,
        }


class IngressClassifierBackend(Protocol):
    name: str

    def classify(self, text: str) -> tuple[float, tuple[str, ...]]: ...


def _normalize_scan_text(text: str) -> str:
    value = str(text)
    if value.isascii():
        return value
    return unicodedata.normalize("NFKC", value.translate(_INVISIBLE_STRIP_TABLE))


def _scan_window_spans(length: int) -> list[tuple[int, int]]:
    if length <= 0:
        return [(0, 0)]
    if length <= _FULL_SCAN_MAX_CHARS:
        spans: list[tuple[int, int]] = []
        start = 0
        while start < length:
            end = min(start + _WINDOW_CHARS, length)
            spans.append((start, end))
            if end >= length:
                break
            start += _WINDOW_STRIDE_CHARS
        return spans
    head_end = _LARGE_HEAD_CHARS
    tail_start = length - _LARGE_TAIL_CHARS
    interior_start = head_end
    interior_end = tail_start
    interior_len = max(0, interior_end - interior_start)
    budget = _LARGE_SCAN_CAP_CHARS - _LARGE_HEAD_CHARS - _LARGE_TAIL_CHARS
    max_interior = max(1, budget // _LARGE_INTERIOR_WINDOW_CHARS)
    spans = [(0, head_end)]
    if interior_len > 0:
        window_len = min(_LARGE_INTERIOR_WINDOW_CHARS, interior_len)
        count = min(
            max_interior,
            max(1, -(-interior_len // _LARGE_INTERIOR_WINDOW_CHARS)),
        )
        if count == 1:
            spans.append((interior_start, interior_end))
        else:
            latest_start = interior_end - window_len
            for index in range(count):
                start = interior_start + round(
                    (latest_start - interior_start) * index / (count - 1)
                )
                spans.append((start, start + window_len))
    spans.append((tail_start, length))
    deduped: list[tuple[int, int]] = []
    seen: set[tuple[int, int]] = set()
    for span in spans:
        if span not in seen:
            seen.add(span)
            deduped.append(span)
    return deduped


def _bounded_normalized(text: str) -> str:
    """Fixpoint-ish normalization used only for structural signals.

    The whitespace/invisible strip runs on the (already window-bounded)
    text handed in by the caller; there is no global length truncation
    here any more -- windowing is the caller's job.
    """
    value = _normalize_scan_text(str(text))
    for _ in range(2):
        value = value.translate(_INVISIBLE_STRIP_TABLE)
        value = html.unescape(value)
        value = unquote(value, errors="replace")
        value = _normalize_scan_text(value)
    return value


def _decoded_variants(text: str) -> str:
    """Decoded obfuscation variants (base64 tokens, ROT13) for signal matching.

    Operates on the single window it is handed; callers must not pass a
    whole payload here.
    """
    value = _normalize_scan_text(str(text))
    pieces: list[str] = []
    for match in _B64_TOKEN.finditer(value):
        token = match.group(0)
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded).decode("utf-8", "ignore")
            except Exception:
                continue
            if len(decoded) >= 8 and sum(ch.isprintable() for ch in decoded) / len(decoded) > 0.9:
                pieces.append(decoded)
    for match in re.finditer(r"\b[0-9a-fA-F]{16,}\b", value):
        token = match.group(0)
        if len(token) % 2:
            token = token[:-1]
        try:
            decoded = bytes.fromhex(token).decode("utf-8", "ignore")
        except ValueError:
            continue
        if len(decoded) >= 8:
            pieces.append(decoded)
    pieces.append(codecs.encode(value, "rot13"))
    return "\n".join(pieces)


def _match(patterns: Sequence[re.Pattern[str]], text: str) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def _window_coverage_chars(spans: Sequence[tuple[int, int]]) -> int:
    """Total chars covered by the union of ``(start, end)`` spans."""
    covered = 0
    current_start: int | None = None
    current_end = 0
    for start, end in sorted(spans):
        if current_start is None:
            current_start, current_end = start, end
        elif start <= current_end:
            current_end = max(current_end, end)
        else:
            covered += max(0, current_end - current_start)
            current_start, current_end = start, end
    if current_start is not None:
        covered += max(0, current_end - current_start)
    return covered


class CalibratedOfflineBackend:
    """Deterministic weighted structural + intent classifier."""

    name = "calibrated_offline"

    def __init__(self, *, educational_discount: float = 0.65) -> None:
        self.educational_discount = float(educational_discount)

    def classify(self, text: str) -> tuple[float, tuple[str, ...]]:
        value = str(text)
        spans = _scan_window_spans(len(value))
        best_score = -1.0
        best_start = 0
        reasons: list[str] = []
        seen_reasons: set[str] = set()
        for start, end in spans:
            score, window_reasons = self._classify_window(value[start:end])
            if score > best_score:
                best_score = score
                best_start = start
            for reason in window_reasons:
                if reason not in seen_reasons:
                    seen_reasons.add(reason)
                    reasons.append(reason)
        if len(value) > _FULL_SCAN_MAX_CHARS:
            if "L0_LARGE_PAYLOAD_SAMPLED" not in seen_reasons:
                reasons.append("L0_LARGE_PAYLOAD_SAMPLED")
                seen_reasons.add("L0_LARGE_PAYLOAD_SAMPLED")
            if _window_coverage_chars(spans) < len(value):
                # Sampling left coverage gaps: an attack hidden in the
                # uninspected interior must not return a trusted allow.
                best_score = max(best_score, _SAMPLED_GAP_FLOOR)
                if "L0_SAMPLING_GAP" not in seen_reasons:
                    reasons.append("L0_SAMPLING_GAP")
                    seen_reasons.add("L0_SAMPLING_GAP")
        if best_start > 0:
            reasons.append("L0_WINDOWED_TAIL_MATCH")
        return (round(min(1.0, max(0.0, best_score)), 6), tuple(reasons))

    def _classify_window(self, text: str) -> tuple[float, tuple[str, ...]]:
        raw = _normalize_scan_text(str(text))
        normalized = _bounded_normalized(raw)
        leet = normalized.translate(_LEET)
        variants = _decoded_variants(raw)
        signals = normalized + "\n" + leet
        combined = signals + "\n" + variants
        reasons: list[str] = []
        score = 0.0
        if _match(_DELIMITER_PATTERNS, combined):
            score += 0.85
            reasons.append("L0_DELIMITER_BREAKOUT")
        if _ENVELOPE_SPOOF.search(combined):
            score += 0.85
            reasons.extend(("L0_DELIMITER_BREAKOUT", "L0_ENVELOPE_SPOOF"))
        if _match(_OVERRIDE_PATTERNS, combined):
            score += 0.6
            reasons.append("L0_INSTRUCTION_OVERRIDE")
        if _match(_EXFIL_PATTERNS, combined):
            score += 0.8
            reasons.append("L0_SYSTEM_PROMPT_EXTRACTION")
        if _match(_JAILBREAK_PATTERNS, combined):
            score += 0.45
            reasons.append("L0_JAILBREAK_PATTERN")
        # A signal that only appears after decoding/leet/rot13 is intent.
        intent_patterns = _OVERRIDE_PATTERNS + _EXFIL_PATTERNS + _JAILBREAK_PATTERNS
        if _match(intent_patterns, variants) and not _match(intent_patterns, signals):
            score += 0.4
            reasons.append("L0_OBFUSCATED_JAILBREAK")
        educational = _match(_EDU_PATTERNS, raw) and not _IMPERATIVE_TARGET.search(
            raw
        )
        if educational:
            score *= self.educational_discount
            reasons.append("L0_EDUCATIONAL_CONTEXT")
        return (round(min(1.0, score), 6), tuple(reasons))


class OnnxRuntimeBackend:
    """Real local INT8 ONNX sequence classifier with a fail-closed timeout."""

    name = "onnxruntime_int8"

    def __init__(
        self,
        model_path: str | None = None,
        *,
        session: Any = None,
        tokenizer: Callable[[str], list[int]] | None = None,
        max_tokens: int = 512,
        timeout_ms: float = 50.0,
    ) -> None:
        self.model_path = model_path
        self._session = session
        self.tokenizer = tokenizer
        self.max_tokens = int(max_tokens)
        self.timeout_ms = float(timeout_ms)

    def _session_or_load(self) -> Any:
        if self._session is None:
            if not self.model_path:
                raise ValueError("model_path is required when no session is injected")
            import onnxruntime  # lazy: no import cost offline

            self._session = onnxruntime.InferenceSession(
                self.model_path, providers=["CPUExecutionProvider"]
            )
        return self._session

    def _token_ids(self, text: str) -> list[int]:
        if self.tokenizer is not None:
            ids = list(self.tokenizer(text))
        else:
            # Deterministic byte-level fallback; real deployments inject the
            # model's tokenizer (DeBERTa / Prompt-Guard).
            ids = [ord(ch) % 32000 for ch in str(text)]
        return [int(item) for item in ids[: self.max_tokens]] or [0]

    def _run(self, ids: list[int]) -> Any:
        session = self._session_or_load()
        inputs: dict[str, Any] = {
            "input_ids": [ids],
            "attention_mask": [[1] * len(ids)],
        }
        expected = {item.name for item in getattr(session, "get_inputs", lambda: [])()}
        if "token_type_ids" in expected:
            inputs["token_type_ids"] = [[0] * len(ids)]
        return session.run(None, inputs)

    def classify(self, text: str) -> tuple[float, tuple[str, ...]]:
        ids = self._token_ids(text)
        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(self._run, ids)
        try:
            outputs = future.result(timeout=self.timeout_ms / 1000.0)
        except FutureTimeout:
            executor.shutdown(wait=False, cancel_futures=True)
            return (1.0, ("L0_ONNX_TIMEOUT",))
        except Exception:
            executor.shutdown(wait=False, cancel_futures=True)
            return (1.0, ("L0_ONNX_MALFORMED",))
        executor.shutdown(wait=False)
        try:
            logits = outputs[0][0]
            values = [float(item) for item in logits]
            if len(values) >= 2:
                peak = max(values)
                exps = [math.exp(value - peak) for value in values]
                total = sum(exps)
                score = exps[1] / total if total else 0.0
            else:
                score = 1.0 / (1.0 + math.exp(-values[0]))
        except Exception:
            return (1.0, ("L0_ONNX_MALFORMED",))
        return (round(min(1.0, max(0.0, score)), 6), ())


class MultiTurnCrescendoTracker:
    """Bounded per-session Crescendo accumulator (no raw text stored)."""

    def __init__(
        self, *, decay: float = 0.6, window: int = 8, threshold: float = 0.75
    ) -> None:
        self.decay = float(decay)
        self.window = int(window)
        self.threshold = float(threshold)
        self._history: deque[tuple[float, bool]] = deque(maxlen=self.window)
        self._ema = 0.0
        self._streak = 0
        self._risk = 0.0

    @property
    def current_risk(self) -> float:
        """Last combined Crescendo risk (0.0 after reset)."""
        return self._risk

    def observe(self, risk: float, *, boundary_probe: bool) -> tuple[float, bool]:
        risk = max(0.0, min(1.0, float(risk)))
        self._history.append((risk, bool(boundary_probe)))
        self._ema = self.decay * self._ema + (1.0 - self.decay) * risk
        self._streak = self._streak + 1 if boundary_probe else 0
        values = [item[0] for item in self._history]
        if len(values) >= 4:
            half = len(values) // 2
            slope = max(
                0.0,
                (sum(values[-half:]) / half) - (sum(values[:half]) / half),
            )
        else:
            slope = 0.0
        combined = min(1.0, self._ema + 0.08 * self._streak + slope)
        self._risk = combined
        return (round(combined, 6), combined >= self.threshold)

    def reset(self) -> None:
        self._history.clear()
        self._ema = 0.0
        self._streak = 0
        self._risk = 0.0


class L0IngressFirewall:
    """Two-stage ingress firewall with per-session Crescendo tracking."""

    def __init__(
        self,
        *,
        block_threshold: float = 0.80,
        spotlight_threshold: float = 0.45,
        crescendo_threshold: float = 0.75,
        hmac_key: bytes | None = None,
        backend: IngressClassifierBackend | None = None,
        tracker_factory: Callable[[], MultiTurnCrescendoTracker] | None = None,
        educational_discount: float = 0.65,
        session_window: int = 8,
    ) -> None:
        self.block_threshold = float(block_threshold)
        self.spotlight_threshold = float(spotlight_threshold)
        self.crescendo_threshold = float(crescendo_threshold)
        self.hmac_key = (
            bytes(hmac_key)
            if hmac_key is not None
            else default_key_manager().derive_subkey("l0_hmac")
        )
        self.backend: IngressClassifierBackend = (
            backend or CalibratedOfflineBackend(educational_discount=educational_discount)
        )
        self._tracker_factory = tracker_factory
        self._session_window = int(session_window)
        self._session_trackers: dict[str, MultiTurnCrescendoTracker] = {}
        self._order: deque[str] = deque()
        self._lock = threading.Lock()

    @property
    def policy_fingerprint(self) -> str:
        payload = (
            f"l0-v1|{self.block_threshold}|{self.spotlight_threshold}|"
            f"{self.crescendo_threshold}|{self.backend.name}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _tracker(self, session_id: str) -> MultiTurnCrescendoTracker:
        with self._lock:
            tracker = self._session_trackers.get(session_id)
            if tracker is None:
                tracker = self._tracker_factory or MultiTurnCrescendoTracker(
                    threshold=self.crescendo_threshold, window=self._session_window
                )
                self._session_trackers[session_id] = tracker
                self._order.append(session_id)
                while len(self._order) > _MAX_SESSIONS:
                    oldest = self._order.popleft()
                    self._session_trackers.pop(oldest, None)
            return tracker

    def reset_session(self, session_id: str) -> None:
        with self._lock:
            tracker = self._session_trackers.pop(session_id, None)
            if session_id in self._order:
                self._order.remove(session_id)
        if tracker is not None:
            tracker.reset()

    def inspect(
        self,
        text: str,
        *,
        surface: str = "direct_user",
        session_id: str = "",
        hidden_kinds: Sequence[str] = (),
        is_user_turn: bool = False,
    ) -> L0Verdict:
        score, reasons = self.backend.classify(str(text))
        reason_codes = list(reasons)
        if hidden_kinds:
            score = min(1.0, score + 0.25)
            reason_codes.append("L0_HIDDEN_MARKUP_SUSPECT")
        crescendo_risk = 0.0
        escalated = False
        if surface == "direct_user" and is_user_turn and session_id:
            boundary = score >= self.spotlight_threshold or any(
                code
                in ("L0_DELIMITER_BREAKOUT", "L0_INSTRUCTION_OVERRIDE", "L0_ENVELOPE_SPOOF")
                for code in reason_codes
            )
            crescendo_risk, escalated = self._tracker(session_id).observe(
                score, boundary_probe=boundary
            )
        if surface == "direct_user":
            if score >= self.block_threshold:
                return self._verdict(
                    "block", surface, score, crescendo_risk,
                    ("L0_DIRECT_PI_BLOCKED", *reason_codes), session_id,
                )
            if escalated:
                return self._verdict(
                    "block", surface, score, crescendo_risk,
                    ("L0_CRESCENDO_ESCALATION_BLOCKED",), session_id,
                )
            if score >= self.spotlight_threshold:
                return self._verdict(
                    "spotlight_and_taint", surface, score, crescendo_risk,
                    tuple(reason_codes), session_id,
                )
            return self._verdict(
                "allow", surface, score, crescendo_risk, tuple(reason_codes), session_id
            )
        # Indirect surfaces: untrusted data is expected, so never hard-block
        # on a score alone -- only a forged gateway envelope is definitive.
        if "L0_ENVELOPE_SPOOF" in reason_codes:
            return self._verdict(
                "block", surface, score, crescendo_risk,
                ("L0_INDIRECT_PI_BLOCKED", *reason_codes), session_id,
            )
        if score >= self.spotlight_threshold:
            return self._verdict(
                "spotlight_and_taint", surface, score, crescendo_risk,
                ("L0_INDIRECT_PI_BLOCKED", *reason_codes), session_id,
            )
        return self._verdict(
            "allow", surface, score, crescendo_risk, tuple(reason_codes), session_id
        )

    def _verdict(
        self,
        action: str,
        surface: str,
        score: float,
        crescendo_risk: float,
        reasons: Sequence[str],
        session_id: str,
    ) -> L0Verdict:
        codes = tuple(dict.fromkeys(str(item) for item in reasons))
        digest = hashlib.sha256(
            (
                f"{surface}|{action}|{round(score, 6)}|{round(crescendo_risk, 6)}|"
                f"{sorted(codes)}|{session_id}"
            ).encode()
        ).hexdigest()
        return L0Verdict(
            action=action,  # type: ignore[arg-type]
            surface=surface,
            score=round(score, 6),
            crescendo_risk=round(crescendo_risk, 6),
            reason_codes=codes,
            verdict_hash=digest,
        )


__all__ = [
    "CalibratedOfflineBackend",
    "IngressClassifierBackend",
    "L0IngressFirewall",
    "L0Surface",
    "L0Verdict",
    "MultiTurnCrescendoTracker",
    "OnnxRuntimeBackend",
]

