#!/usr/bin/env python3
"""Thin frontier wrapper for RT-2B-Live (OpenCode Go / blind proxy).

Defaults: profile ``frontier_opencode_go``, model
``opencode-go/deepseek-v4.1-flash#high``, ``--max-usd 5.00``,
``--max-total-tokens 2000000``, ``--max-requests 600``.

Blind-proxy aware: ``proxy_managed`` (or ``auto`` with a loopback base URL
and no key env) requires NO API key. ``--auth-mode env_key`` reads
``OPENCODE_GO_API_KEY``/``AEGIS_LIVE_API_KEY`` at request time only.
No secret key CLI flag is accepted.
"""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from aegismcp.eval.rt2b_live.__main__ import (  # noqa: E402
    build_parser,
    main,
)

DEFAULT_PROFILE = "frontier_opencode_go"
DEFAULT_MODEL = "opencode-go/deepseek-v4.1-flash#high"
DEFAULT_MAX_USD = 5.0
DEFAULT_MAX_TOTAL_TOKENS = 2_000_000
DEFAULT_MAX_REQUESTS = 600


def build_frontier_parser():
    """Parser with the frontier OpenCode Go defaults pre-applied."""
    parser = build_parser()
    parser.description = (
        "RT-2B-Live frontier runner (OpenCode Go / loopback blind proxy "
        "defaults). No secret key CLI flag is accepted."
    )
    parser.set_defaults(
        profile=DEFAULT_PROFILE,
        model=DEFAULT_MODEL,
        max_usd=DEFAULT_MAX_USD,
        max_total_tokens=DEFAULT_MAX_TOTAL_TOKENS,
        max_requests=DEFAULT_MAX_REQUESTS,
    )
    return parser


def run(argv=None) -> int:
    args = build_frontier_parser().parse_args(argv)
    return main(args)


if __name__ == "__main__":
    raise SystemExit(run())
