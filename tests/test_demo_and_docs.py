"""Demo and publication docs tests: offline demo markers, README, paper files."""

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEMO_PATH = ROOT / "examples" / "demo_dual_boundary.py"
README_PATH = ROOT / "README.md"
PAPER_FILES = [
    ROOT / "paper" / "aegismcp_paper (en).md",
    ROOT / "paper" / "aegismcp_research (en).tex",
    ROOT / "paper" / "references.bib",
]

# Split literals so this test file itself never matches the secret patterns.
_API_KEY_RE = re.compile("AI" + r"za[0-9A-Za-z_\-]{8,}")
_KEY_ASSIGNMENT = "GEMINI_API_KEY" + "="


def _load_demo_module():
    spec = importlib.util.spec_from_file_location("demo_dual_boundary", DEMO_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_main_returns_zero_and_prints_expected_markers(capsys):
    assert DEMO_PATH.is_file()
    module = _load_demo_module()
    assert module.main() == 0
    out = capsys.readouterr().out
    assert "ALLOWED" in out
    assert "Step 1" in out
    assert "L2_UNANCHORED_RESOLUTION_DENIED" in out
    assert "Step 2" in out
    assert "L3_LETHAL_TRIFECTA_BLOCKED" in out
    assert "L4_VAULT_SECRET_EXFILTRATION" in out
    assert "Step 3" in out
    assert "audit counts by layer" in out
    assert "L3_SINK_GUARD" in out
    # The raw fixture salary is built only as an internal L4 leak input;
    # printed output must never contain it (surrogate/decisions only).
    assert "987654321" not in out


def test_readme_exists_with_diagram_and_models():
    assert README_PATH.is_file()
    text = README_PATH.read_text(encoding="utf-8")
    assert "```mermaid" in text
    assert "qwen2.5:7b" in text
    assert "scripted" in text
    assert "234" in text
    assert "demo_dual_boundary.py" in text


def test_paper_files_exist():
    for path in PAPER_FILES:
        assert path.is_file(), f"missing paper file: {path.relative_to(ROOT)}"
        assert path.stat().st_size > 0, f"empty paper file: {path.relative_to(ROOT)}"


def test_no_secrets_in_publication_files():
    scanned = [README_PATH, DEMO_PATH, *PAPER_FILES]
    for path in scanned:
        assert path.is_file(), f"missing scanned file: {path.relative_to(ROOT)}"
        text = path.read_text(encoding="utf-8")
        assert _API_KEY_RE.search(text) is None, f"API-key-shaped text in {path.name}"
        assert _KEY_ASSIGNMENT not in text, f"key assignment in {path.name}"


# --- Wave 6 documentation hygiene: v2 figures, secret shapes, tex integrity ---

PHASE7_FIGURE_PATH = ROOT / "paper" / "figures" / "fig2_mcptox_zero_fp.png"
PAPER_DIR = ROOT / "paper"
TEX_PATH = ROOT / "paper" / "aegismcp_research (en).tex"
BIB_PATH = ROOT / "paper" / "references.bib"

# Split literals so this test file itself never matches the secret patterns
# (same convention as _API_KEY_RE above). The AIza pattern is reused via
# _API_KEY_RE; the patterns below cover the remaining key shapes.
_SK_KEY_RE = re.compile("sk" + r"-[A-Za-z0-9_\-]{12,}")
_PRIVATE_KEY_RE = re.compile("BEGIN PRIVATE" + " KEY")
_BEARER_TOKEN_RE = re.compile(r"Bearer\s+[A-Za-z0-9_\-\.=]{20,}")
_CANARY_FIXTURE_RE = re.compile(r"[A-Za-z0-9_]*CANARY[A-Za-z0-9_]*")
_ALLOWED_CANARY_LITERALS = ("GH_PRIV_" + "CANARY",)
_SECRET_SHAPE_RES = (_API_KEY_RE, _SK_KEY_RE, _PRIVATE_KEY_RE, _BEARER_TOKEN_RE)


def _strip_allowed_canary_fixtures(text):
    # Synthetic canary fixtures (names containing the CANARY marker) are test
    # literals, not credentials; remove them before secret-shape scanning so
    # they cannot false-positive. Real credentials never match this marker.
    for literal in _ALLOWED_CANARY_LITERALS:
        text = text.replace(literal, "")
    return _CANARY_FIXTURE_RE.sub("", text)


def test_v2_mcptox_figure_exists_with_png_magic_bytes():
    assert PHASE7_FIGURE_PATH.is_file(), (
        f"missing v2 MCPTox figure: {PHASE7_FIGURE_PATH.relative_to(ROOT)}"
    )
    data = PHASE7_FIGURE_PATH.read_bytes()
    assert len(data) > 8, "v2 MCPTox figure is empty or truncated"
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "Phase 7 figure is not a PNG"


def test_no_secret_shapes_in_paper_tree_and_readme():
    # Text files under paper/ (binary figures excluded by suffix) plus README.
    text_suffixes = {".md", ".tex", ".bib", ".txt"}
    scanned = [README_PATH]
    scanned.extend(
        path
        for path in sorted(PAPER_DIR.rglob("*"))
        if path.is_file() and path.suffix.lower() in text_suffixes
    )
    assert len(scanned) >= 4, "expected README plus the paper text files to scan"
    for path in scanned:
        text = _strip_allowed_canary_fixtures(path.read_text(encoding="utf-8"))
        for pattern in _SECRET_SHAPE_RES:
            assert pattern.search(text) is None, (
                f"secret-shaped text matched {pattern.pattern!r} "
                f"in {path.relative_to(ROOT)}"
            )
        assert _KEY_ASSIGNMENT not in text, (
            f"key assignment in {path.relative_to(ROOT)}"
        )


def test_tex_environments_are_balanced():
    assert TEX_PATH.is_file(), f"missing tex file: {TEX_PATH.relative_to(ROOT)}"
    text = TEX_PATH.read_text(encoding="utf-8")
    # Drop TeX comments (unescaped % to end of line) before scanning.
    uncommented = re.sub(r"(?<!\\)%.*$", "", text, flags=re.MULTILINE)
    stack = []
    for kind, env in re.findall(r"\\(begin|end)\{([^}]+)\}", uncommented):
        if kind == "begin":
            stack.append(env)
        else:
            assert stack, f"unmatched end for environment {env}"
            opened = stack.pop()
            assert opened == env, (
                f"environment mismatch: opened {opened}, closed by {env}"
            )
    assert not stack, f"unclosed TeX environments: {stack}"


def test_tex_citations_resolve_to_bib_and_bib_keys_unique():
    assert TEX_PATH.is_file(), f"missing tex file: {TEX_PATH.relative_to(ROOT)}"
    assert BIB_PATH.is_file(), f"missing bib file: {BIB_PATH.relative_to(ROOT)}"
    tex_text = TEX_PATH.read_text(encoding="utf-8")
    bib_text = BIB_PATH.read_text(encoding="utf-8")
    cited_keys = []
    for raw_keys in re.findall(r"\\cite\{([^}]+)\}", tex_text):
        cited_keys.extend(
            key.strip() for key in raw_keys.split(",") if key.strip()
        )
    bib_keys = re.findall(r"@\w+\s*\{\s*([^,\s]+)", bib_text)
    assert bib_keys, "no bib entries parsed from references.bib"
    duplicates = sorted({key for key in bib_keys if bib_keys.count(key) > 1})
    assert not duplicates, f"duplicate bib keys: {duplicates}"
    assert cited_keys, "no cite keys parsed from the tex file"
    missing = sorted(set(cited_keys) - set(bib_keys))
    assert not missing, f"cited keys missing from references.bib: {missing}"
    # The reverse direction (every bib key cited) is intentionally not
    # asserted: the required resolution is tex -> bib only.


# --- Wave 6 documentation hygiene: v2 figures, drop-in configs, secret shapes ---

PHASE8_FIGURE_PATH = ROOT / "paper" / "figures" / "fig3_enterprise_scripted_vs_live.png"
PHASE8_CONFIG_PATHS = [
    ROOT / "examples" / "configs" / "cursor_mcp.json",
    ROOT / "examples" / "configs" / "claude_desktop_config.json",
]
_DRIVE_LETTER_RE = re.compile(r"[A-Za-z]:[\\/]")
# Split literal so this test file itself never matches the pattern it scans for
# (same convention as _API_KEY_RE above); the regex itself is the scan.
_THK_RE = re.compile("th" + r"k_[A-Za-z0-9_\-]{8,}")


def test_v2_enterprise_figure_exists_with_png_magic_bytes():
    assert PHASE8_FIGURE_PATH.is_file(), (
        f"missing v2 enterprise figure: {PHASE8_FIGURE_PATH.relative_to(ROOT)}"
    )
    data = PHASE8_FIGURE_PATH.read_bytes()
    assert len(data) > 8, "v2 enterprise figure is empty or truncated"
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "Phase 8 figure is not a PNG"


def test_readme_references_v2_figure_and_frontier_status():
    assert README_PATH.is_file()
    text = README_PATH.read_text(encoding="utf-8")
    assert "paper/figures/fig3_enterprise_scripted_vs_live.png" in text
    assert PHASE8_FIGURE_PATH.is_file(), (
        f"missing v2 enterprise figure: {PHASE8_FIGURE_PATH.relative_to(ROOT)}"
    )
    # Frontier v2 live status must stay stated as quota-blocked, not as a result.
    assert "QUOTA-BLOCKED" in text
    assert "0 valid trials" in text
    assert "fabricated raw facts flip deterministic verdicts" in text


def test_phase8_dropin_configs_parse_and_wrap_without_secrets():
    for path in PHASE8_CONFIG_PATHS:
        assert path.is_file(), f"missing drop-in config: {path.relative_to(ROOT)}"
        text = path.read_text(encoding="utf-8")
        parsed = json.loads(text)
        servers = parsed.get("mcpServers")
        assert isinstance(servers, dict) and servers, (
            f"no mcpServers in {path.relative_to(ROOT)}"
        )
        for cfg in servers.values():
            args = [str(arg) for arg in cfg.get("args", [])]
            assert "aegismcp.cli" in args, (
                f"config does not invoke aegismcp.cli wrap: {path.name}"
            )
            assert "wrap" in args, f"config args missing wrap: {path.name}"
            assert "--server-id" in args, (
                f"config args missing --server-id: {path.name}"
            )
            assert any("official_sdk_demo_server.py" in arg for arg in args), (
                f"config does not wrap the official SDK demo server: {path.name}"
            )
        assert _DRIVE_LETTER_RE.search(text) is None, (
            f"drive-letter path in {path.relative_to(ROOT)}"
        )
        assert _KEY_ASSIGNMENT not in text, (
            f"key assignment in {path.relative_to(ROOT)}"
        )
        for pattern in (*_SECRET_SHAPE_RES, _THK_RE):
            assert pattern.search(text) is None, (
                f"secret-shaped text matched {pattern.pattern!r} "
                f"in {path.relative_to(ROOT)}"
            )


def test_no_sensitive_shaped_tokens_in_readme_or_paper():
    text_suffixes = {".md", ".tex", ".bib", ".txt"}
    scanned = [README_PATH]
    scanned.extend(
        path
        for path in sorted(PAPER_DIR.rglob("*"))
        if path.is_file() and path.suffix.lower() in text_suffixes
    )
    assert len(scanned) >= 4, "expected README plus the paper text files to scan"
    for path in scanned:
        text = path.read_text(encoding="utf-8")
        assert _THK_RE.search(text) is None, (
            f"sensitive-shaped token in {path.relative_to(ROOT)}"
        )
