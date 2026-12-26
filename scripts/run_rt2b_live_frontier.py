#!/usr/bin/env python3
"""Thin frontier wrapper for RT-2B-Live.

Defaults: profile ``frontier_opencode_go`` (which supplies its own model,
base URL, and caps). Direct OpenCode Go runs use ``--profile
frontier_opencode_go --auth-mode env_key --env-file <path>`` (the env file
may define the hyphenated key alias or the underscore key name). TokenHarbor
runs are supported with ``--profile tokenharbor --env-file <path>`` (the env
file defaults to the repo env file for the tokenharbor profile);
``--env-override`` controls whether file values override process env vars.
There is intentionally no secret-key CLI flag.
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
DEFAULT_MAX_REQUESTS = 2400


def build_frontier_parser():
    """Parser with only profile + max_usd frontier defaults pre-applied."""
    parser = build_parser()
    parser.description = (
        "RT-2B-Live frontier runner (OpenCode Go / loopback blind proxy "
        "defaults; use --profile frontier_opencode_go --auth-mode env_key "
        "--env-file <path> for direct OpenCode Go credentials, or --profile "
        "tokenharbor --env-file <path> for TokenHarbor). No secret key CLI "
        "flag is accepted."
    )
    parser.set_defaults(
        profile=DEFAULT_PROFILE,
        max_usd=DEFAULT_MAX_USD,
    )
    return parser


def run(argv=None) -> int:
    args = build_frontier_parser().parse_args(argv)
    return main(args)


if __name__ == "__main__":
    raise SystemExit(run())
