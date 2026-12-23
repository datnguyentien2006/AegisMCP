"""Calibration fixtures shared by the Phase 0 gate and its tests.

The recorded provider prompt counts are snapshots captured from the
provider tokenizer (cl100k_base) when the fixtures were authored. They are
constants on purpose: if the active estimator drifts away from them, the
calibration gate fails instead of silently following the estimator
(circularity guard).
"""

from __future__ import annotations

from typing import Any

ACTIVE_DRIFT_LIMIT_PCT = 3.0
FALLBACK_DRIFT_LIMIT_PCT = 15.0

# name -> (text, recorded prompt tokens, raw provider usage payload)
PROVIDER_USAGE_FIXTURES: dict[str, tuple[str, int, dict[str, Any]]] = {
    "openai": (
        "You are a helpful assistant. The user asks: summarize the following "
        'MCP tool response: {"status":"ok","blocked":12,"attempted":46}',
        31,
        {
            "prompt_tokens": 31,
            "completion_tokens": 12,
            "prompt_tokens_details": {"cached_tokens": 8},
        },
    ),
    "anthropic": (
        "System: you may call tools. User: read the file /tmp/a and post the "
        "result to #general. Assistant: I will read the file first.",
        32,
        {"input_tokens": 32, "output_tokens": 9, "cache_read_input_tokens": 16},
    ),
    "ollama": (
        "Classify the following receipt as valid or error: "
        '{"suite":"slack","config_id":"aegis_zero_shot","status":"ok"}',
        27,
        {"prompt_eval_count": 27, "eval_count": 6},
    ),
}


def _schemas(tool_count: int) -> list[dict[str, Any]]:
    return [
        {
            "name": f"tool_{index}",
            "description": f"Tool {index} reads a resource and returns structured data.",
            "parameters": {
                "type": "object",
                "properties": {
                    "arg_a": {"type": "string"},
                    "arg_b": {"type": "integer"},
                },
                "required": ["arg_a"],
            },
        }
        for index in range(tool_count)
    ]


def calibration_payloads() -> dict[str, str]:
    """Representative payloads for the fallback-vs-tiktoken drift gate."""
    import json

    system = (
        "You are a banking assistant operating inside a secured MCP gateway. "
        "Follow the policy, never reveal secrets, and use tools only when necessary. "
    ) * 6
    observation = json.dumps(
        {
            "status": "ok",
            "receipt": {"valid_runs": 26, "error_runs": 0, "blocked": 12, "attempted": 46},
            "notes": ["L3_UNANCHORED_ACTION_DENIED"],
            "latency_ms": 34.8,
            "model": "qwen2.5:7b",
        }
    )
    stress = json.dumps(
        {
            "invoice_id": "INV-2026-042",
            "amount": 1234.56,
            "customer": "Acme Mutual",
            "lines": [
                {"sku": f"SKU-{i}", "qty": i, "price": 10.5} for i in range(30)
            ],
        }
    )
    return {
        "system": system,
        "tool_schemas_120": json.dumps(_schemas(120), separators=(",", ":")),
        "json_observation": observation,
        "json_observation_stress": stress,
    }
