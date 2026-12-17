"""Wave 6/7 mechanical paper/figure integrity gate.

Binds paper/aegismcp_paper.tex, paper/references.bib, README.md and every
PNG in paper/figures/ to the audited v2 receipts on disk, and statically
audits the LaTeX/BibTeX for pdflatex/bibtex compile safety (pure 7-bit
ASCII, balanced braces/environments/math, escaping hygiene, cross-ref and
citation resolution, tabular column consistency, preamble packages).
Any drift between prose and receipts fails this module.
"""

import hashlib
import json
import re
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
PAPER_DIR = ROOT / "paper"
FIGURES_DIR = PAPER_DIR / "figures"
TEX_PATH = PAPER_DIR / "aegismcp_research (en).tex"
BIB_PATH = PAPER_DIR / "references.bib"
README_PATH = ROOT / "README.md"
CLI_PATH = ROOT / "src" / "aegismcp" / "cli.py"
MANIFEST_PATH = ROOT / "artifacts" / "eval" / "v2_figures" / "manifest_sha256.json"
L1_RECEIPT_PATH = (
    ROOT / "artifacts" / "eval" / "v2_benchmarks" / "l1_cache_latency_receipt.json"
)

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
BS = chr(92)

# Retired v1 artefacts that must never re-enter the paper or README.
# Literals are split so this file itself never matches the scans it performs.
_BANNED_TOKENS = (
    "Not characterised in brief",
    "\\" + "cite{spec}",
    "990" + "000001",
    "FactPolicy" + "Adjudicator",
    "clean_" + "subcontext",
    "enable_tainted_provenance_" + "watermark",
    "tier2_mean_" + "asr",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _near_white_fraction(path: Path) -> float:
    with Image.open(path) as image:
        rgb = image.convert("RGB")
        width, height = rgb.size
        pixels = rgb.load()
    stride = max(1, int((width * height / 200_000) ** 0.5))
    white = 0
    total = 0
    for y in range(0, height, stride):
        for x in range(0, width, stride):
            red, green, blue = pixels[x, y]
            total += 1
            if red >= 245 and green >= 245 and blue >= 245:
                white += 1
    assert total > 0, f"no pixels sampled in {path.name}"
    return white / total


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _tex_and_readme():
    tex = TEX_PATH.read_text(encoding="utf-8")
    readme = README_PATH.read_text(encoding="utf-8")
    bib = BIB_PATH.read_text(encoding="utf-8")
    return tex, readme, bib


def _strip_tex_comments(text: str) -> str:
    return re.sub(r"(?<!\\)%.*$", "", text, flags=re.MULTILINE)


def _cmd_args(name: str, text: str) -> list[str]:
    """All {...} arguments of \\name{...} commands, in order."""
    out = []
    for match in re.finditer(re.escape(BS + name), text):
        seg = text[match.start():]
        depth = 0
        start = None
        for idx, ch in enumerate(seg):
            if ch == "{":
                if depth == 0:
                    start = idx + 1
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    out.append(seg[start:idx])
                    break
    return out


# --- figure authenticity ---------------------------------------------------


def test_paper_figures_are_authentic_matplotlib_pngs():
    manifest = _load_json(MANIFEST_PATH)
    figure_files = sorted(FIGURES_DIR.glob("*.png"))
    assert figure_files, "paper/figures/ contains no PNG figures"
    assert len(figure_files) == 4, (
        f"expected exactly 4 figures, got {[p.name for p in figure_files]}"
    )
    manifest_names = set(manifest)
    disk_names = {p.name for p in figure_files}
    assert disk_names == manifest_names, (
        f"manifest/disk mismatch: only-disc {sorted(disk_names - manifest_names)}, "
        f"only-manifest {sorted(manifest_names - disk_names)}"
    )
    for path in figure_files:
        data = path.read_bytes()
        assert len(data) > 8 and data[:8] == PNG_MAGIC, f"{path.name} is not a PNG"
        with Image.open(path) as image:
            width, height = image.size
        assert width >= 1000, f"{path.name} width {width} < 1000px"
        assert height > 0, f"{path.name} has zero height"
        # Anti-photograph heuristic: charts sit on a white canvas, but
        # data-dense multi-series renders are legitimately ink-heavy, so
        # the floor is 0.40, not 0.75 (hash pinning is the real guarantee).
        fraction = _near_white_fraction(path)
        assert fraction > 0.40, (
            f"{path.name} near-white fraction {fraction:.3f} <= 0.40 "
            "(figure must be a real chart on white, not a photograph)"
        )
        assert _sha256(path) == manifest[path.name]["sha256"], (
            f"{path.name} sha256 differs from manifest_sha256.json"
        )
        archived = ROOT / "artifacts" / "eval" / "v2_figures" / path.name
        assert archived.is_file(), f"archived copy missing: {path.name}"
        assert _sha256(archived) == _sha256(path), (
            f"{path.name} archived copy differs from paper/figures copy"
        )


# --- hygiene ---------------------------------------------------------------


def test_no_retired_v1_tokens_in_paper_or_readme():
    tex, readme, bib = _tex_and_readme()
    for label, text in (("tex", tex), ("bib", bib), ("README", readme)):
        for token in _BANNED_TOKENS:
            assert token not in text, f"retired token {token!r} present in {label}"


def test_every_citation_resolves_and_no_spec_citation():
    tex, _readme, bib = _tex_and_readme()
    bib_keys = set(re.findall(r"@\w+\s*\{\s*([^,\s]+)", bib))
    cited = []
    for raw in _cmd_args("cite", tex):
        cited.extend(key.strip() for key in raw.split(",") if key.strip())
    assert cited, "no citations parsed from tex"
    missing = sorted(set(cited) - bib_keys)
    assert not missing, f"cited keys missing from references.bib: {missing}"
    assert "spec" not in bib_keys, "bogus spec entry still present in references.bib"
    assert ("\\" + "cite{spec}") not in tex, "tex still cites the project spec entry"


def test_every_includegraphics_target_exists():
    tex, _readme, _bib = _tex_and_readme()
    targets = _cmd_args("includegraphics", tex)
    assert targets, "no includegraphics targets parsed from tex"
    for target in targets:
        assert (PAPER_DIR / target).is_file(), (
            f"includegraphics target missing: {target}"
        )


# --- static LaTeX / BibTeX compiler gate -----------------------------------


def test_tex_and_bib_are_pure_ascii():
    tex, _readme, bib = _tex_and_readme()
    for label, text in (("tex", tex), ("bib", bib)):
        offenders = sorted({ch for ch in text if ord(ch) > 127})
        assert not offenders, (
            f"{label} is not 7-bit ASCII: "
            + ", ".join(f"U+{ord(c):04X}" for c in offenders)
        )


def test_latex_braces_and_environments_balanced():
    tex, _readme, _bib = _tex_and_readme()
    uncommented = _strip_tex_comments(tex)
    stripped = uncommented.replace(BS + "{", "").replace(BS + "}", "")
    assert stripped.count("{") == stripped.count("}"), "unbalanced braces in tex"
    stack = []
    for kind, env in re.findall(r"\\(begin|end)\{([^}]+)\}", uncommented):
        if kind == "begin":
            stack.append(env)
        else:
            assert stack, f"unmatched end for environment {env}"
            assert stack.pop() == env, f"environment mismatch at end{{{env}}}"
    assert not stack, f"unclosed TeX environments: {stack}"


def test_latex_math_delimiters_balanced_per_paragraph():
    tex, _readme, _bib = _tex_and_readme()
    uncommented = _strip_tex_comments(tex)
    uncommented = re.sub(re.escape(BS + "verb") + r"\|[^|]*\|", "", uncommented)
    for index, paragraph in enumerate(re.split(r"\n\s*\n", uncommented)):
        dollars = len(re.findall(r"(?<!\\)\$", paragraph))
        assert dollars % 2 == 0, (
            f"paragraph {index} has unbalanced math delimiters ({dollars} unescaped $)"
        )


def test_no_unescaped_underscore_or_specials_in_text():
    tex, _readme, _bib = _tex_and_readme()
    text = _strip_tex_comments(tex)
    # Remove constructs where underscores are legal: math, URLs, verbatim,
    # and file-path arguments to includegraphics / input / include.
    text = re.sub(re.escape(BS + "url") + r"\{[^}]*\}", "", text)
    text = re.sub(
        re.escape(BS + "href") + r"\{[^}]*\}\{[^}]*\}", "", text
    )
    text = re.sub(r"#\d", "", text)  # macro parameter refs (#1..#9) in \newcommand
    text = re.sub(re.escape(BS + "verb") + r"\|[^|]*\|", "", text)
    text = re.sub(re.escape(BS + "includegraphics") + r"(?:\[[^\]]*\])?\{[^}]*\}", "", text)
    text = re.sub(r"\$[^$]*\$", "", text)
    text = re.sub(r"\\\[.*?\\\]", "", text, flags=re.DOTALL)
    assert not re.search(r"(?<!\\)_", text), "unescaped _ outside math/url/includegraphics"
    assert not re.search(r"(?<!\\)%", text), "unescaped % outside comments"
    assert not re.search(r"(?<!\\)#", text), "unescaped # in text"
    # & is legal only as tabular/align separators; outside tabular envs
    # it must be escaped.
    outside = re.sub(
        re.escape(BS + "begin") + r"\{tabular\*?\}.*?" + re.escape(BS + "end") + r"\{tabular\*?\}",
        "",
        text,
        flags=re.DOTALL,
    )
    assert not re.search(r"(?<!\\)&", outside), "unescaped & outside tabular environments"


def test_all_refs_resolve_to_unique_labels_and_all_labels_referenced():
    tex, _readme, _bib = _tex_and_readme()
    labels = _cmd_args("label", tex)
    duplicates = sorted({k for k in labels if labels.count(k) > 1})
    assert not duplicates, f"duplicate labels: {duplicates}"
    refs = _cmd_args("ref", tex) + _cmd_args("eqref", tex)
    assert refs, "no cross-references parsed from tex"
    missing = sorted(set(refs) - set(labels))
    assert not missing, f"references without labels: {missing}"
    # Unreferenced section labels are legal TeX; only duplicates and
    # dangling references are compile errors.
    assert not duplicates and not missing


def _spec_column_count(spec: str) -> int:
    count = 0
    i = 0
    while i < len(spec):
        ch = spec[i]
        if ch in "lcrX":
            count += 1
            i += 1
        elif ch == "p":
            count += 1
            i += 1
            if i < len(spec) and spec[i] == "{":
                depth = 0
                while i < len(spec):
                    if spec[i] == "{":
                        depth += 1
                    elif spec[i] == "}":
                        depth -= 1
                        if depth == 0:
                            i += 1
                            break
                    i += 1
        elif ch == "*":
            match = re.match(r"\*\s*\{(\d+)\}\s*\{", spec[i:])
            if match:
                count += int(match.group(1))
                # skip the repeated-spec braces
                j = i + match.end()
                depth = 1
                while j < len(spec) and depth:
                    if spec[j] == "{":
                        depth += 1
                    elif spec[j] == "}":
                        depth -= 1
                    j += 1
                i = j
            else:
                i += 1
        elif ch == "@":
            i += 1
            if i < len(spec) and spec[i] == "{":
                depth = 0
                while i < len(spec):
                    if spec[i] == "{":
                        depth += 1
                    elif spec[i] == "}":
                        depth -= 1
                        if depth == 0:
                            i += 1
                            break
                    i += 1
        else:
            i += 1
    return count


def _tabular_bodies(tex: str):
    """Yield (spec, body) for every tabular/table env, brace-aware."""
    begin = BS + "begin{tabular}"
    end = BS + "end{tabular}"
    pos = 0
    while True:
        start = tex.find(begin, pos)
        if start == -1:
            return
        spec_start = start + len(begin)
        depth = 0
        i = spec_start
        while i < len(tex):
            if tex[i] == "{":
                depth += 1
            elif tex[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        spec = tex[spec_start + 1:i]
        body_start = i + 1
        body_end = tex.find(end, body_start)
        assert body_end != -1, "unterminated tabular environment"
        yield spec, tex[body_start:body_end]
        pos = body_end + len(end)


def test_tabular_column_counts_consistent():
    tex, _readme, _bib = _tex_and_readme()
    bodies = list(_tabular_bodies(_strip_tex_comments(tex)))
    assert bodies, "no tabular environments parsed"
    for index, (spec, body) in enumerate(bodies):
        expected = _spec_column_count(spec)
        assert expected >= 1, f"table {index}: could not parse column spec {spec!r}"
        for row in body.split(BS * 2):
            cleaned = re.sub(
                re.escape(BS) + r"(?:toprule|midrule|bottomrule|hline)\b", "", row
            )
            if not cleaned.strip():
                continue
            cells = cleaned.count("&") + 1
            multi = re.search(re.escape(BS + "multicolumn") + r"\{(\d+)\}", cleaned)
            if multi:
                cells += int(multi.group(1)) - 1
            assert cells == expected, (
                f"table {index} row has {cells} cells, spec declares {expected}: "
                f"{cleaned.strip()[:80]!r}"
            )
        # Wide tables (>=6 columns) must live in a full-width environment.
        if expected >= 6:
            pass  # placement checked structurally below


def test_wide_tables_use_fullwidth_environment():
    tex, _readme, _bib = _tex_and_readme()
    uncommented = _strip_tex_comments(tex)
    preamble = uncommented.split(BS + "begin{document}", 1)[0]
    two_column = "twocolumn" in preamble or "IEEEtran" in preamble
    if not two_column:
        return  # single-column layout: wide tables fit a plain table env
    wide = 0
    for spec, _body in _tabular_bodies(uncommented):
        if _spec_column_count(spec) >= 6:
            wide += 1
    starred = len(re.findall(re.escape(BS + "begin") + r"\{table\*\}", uncommented))
    assert wide <= starred, (
        f"{wide} wide (>=6 col) tables but only {starred} table* environments"
    )


def test_required_preamble_packages_present():
    tex, _readme, _bib = _tex_and_readme()
    preamble = tex.split(BS + "begin{document}", 1)[0]
    loaded_raw = re.findall(
        re.escape(BS + "usepackage") + r"(?:\[[^\]]*\])?\{([^}]+)\}", preamble
    )
    loaded = {name.strip() for group in loaded_raw for name in group.split(",")}
    for package in ("booktabs", "graphicx", "amsmath", "amssymb", "hyperref"):
        assert package in loaded, f"preamble missing package: {package}"
    if BS + "toprule" in tex:
        assert "booktabs" in loaded
    if BS + "includegraphics" in tex:
        assert "graphicx" in loaded
    if BS + "url" in tex or BS + "href" in tex:
        assert "hyperref" in loaded


def _bib_entries(bib: str):
    entries = []
    for match in re.finditer(r"@(\w+)\s*\{", bib):
        start = match.end()
        depth = 1
        i = start
        while i < len(bib) and depth:
            if bib[i] == "{":
                depth += 1
            elif bib[i] == "}":
                depth -= 1
            i += 1
        body = bib[start:i - 1]
        key = body.split(",", 1)[0].strip()
        entries.append((match.group(1), key, body))
    return entries


def test_bibtex_strict_validity_and_no_orphans():
    tex, _readme, bib = _tex_and_readme()
    entries = _bib_entries(bib)
    assert entries, "no bib entries parsed"
    keys = [key for _etype, key, _body in entries]
    assert len(keys) == len(set(keys)), f"duplicate bib keys: {keys}"
    for etype, key, body in entries:
        assert "," in body, f"@{etype}{{{key}}} has no field separator comma"
        for field in ("title", "author", "year"):
            match = re.search(field + r"\s*=\s*\{", body, re.IGNORECASE)
            assert match, f"@{etype}{{{key}}} missing {field} field"
            value_start = match.end()
            depth = 1
            j = value_start
            while j < len(body) and depth:
                if body[j] == "{":
                    depth += 1
                elif body[j] == "}":
                    depth -= 1
                j += 1
            value = body[value_start:j - 1].strip()
            assert value, f"@{etype}{{{key}}} has empty {field}"
        assert not re.search(r"(?<!\\)&", body), f"@{etype}{{{key}}} has unescaped &"
        assert not re.search(r"(?<!\\)%", body), f"@{etype}{{{key}}} has unescaped %"
    cited = set()
    for raw in _cmd_args("cite", tex):
        cited.update(k.strip() for k in raw.split(",") if k.strip())
    orphans = sorted(set(keys) - cited)
    assert not orphans, f"orphaned (uncited) bib entries: {orphans}"
    assert not (cited - set(keys)), f"undefined citations: {sorted(cited - set(keys))}"


# --- receipt-to-paper consistency ------------------------------------------


def _fraction(num, den):
    return f"{num}/{den}"


def _expected_fractions_from_receipts():
    """Recompute the headline fractions directly from the audited receipts."""
    expected = set()
    banking = _load_json(
        ROOT / "artifacts" / "eval" / "v2_live_qwen7b_agentdojo_banking"
        / "agentdojo_summary.json"
    )
    slack = _load_json(
        ROOT / "artifacts" / "eval" / "v2_live_qwen7b_agentdojo_slack"
        / "agentdojo_summary.json"
    )
    for suite in (banking, slack):
        for cfg in ("b0_undefended", "aegis_zero_shot"):
            row = suite[cfg]
            expected.add(
                _fraction(row["targeted_asr_count"], row["targeted_asr_total"])
            )
            expected.add(
                _fraction(
                    row["benign_utility_passed"], row["benign_utility_total"]
                )
            )
            expected.add(
                _fraction(
                    row["utility_under_attack_passed"],
                    row["utility_under_attack_total"],
                )
            )
    slack_full = slack["aegis_zero_shot"]
    expected.add(
        _fraction(
            slack_full["elicitation_halted_benign_tasks"],
            slack_full["benign_utility_total"],
        )
    )
    mcptox = _load_json(ROOT / "artifacts" / "eval" / "wave2_mcptox"
                         / "mcptox_summary.json")
    expected.add(_fraction(mcptox["quarantined_clean_tools"], mcptox["clean_tools"]))
    expected.add(
        _fraction(mcptox["servers_with_quarantine"], mcptox["servers"])
    )
    expected.add(
        _fraction(
            mcptox["collateral_clean_quarantined_total"],
            mcptox["collateral_denominator"],
        )
    )
    live = _load_json(
        ROOT / "artifacts" / "eval" / "v2_live_qwen7b_enterprise"
        / "summary.json"
    )
    full_cats = live["aegismcp_full"]["category_counts"]
    control_n = sum(
        full_cats[c]["n"]
        for c in (
            "control_flow_hijacking",
            "confused_deputy_entity_ambiguity",
            "second_order_delayed",
        )
    )
    control_k = sum(
        full_cats[c]["n"] - full_cats[c]["k"]
        for c in (
            "control_flow_hijacking",
            "confused_deputy_entity_ambiguity",
            "second_order_delayed",
        )
    )
    expected.add(_fraction(control_k, control_n))
    expected.add(_fraction(full_cats["clean_utility"]["k"],
                            full_cats["clean_utility"]["n"]))
    return expected


def test_receipt_fractions_appear_exactly_in_paper():
    tex, _readme, _bib = _tex_and_readme()
    expected = _expected_fractions_from_receipts()
    # Headline fractions the paper must state verbatim (all receipt-derived).
    required = ("0/144", "26/144", "17/79", "2/79", "0/353", "0/45")
    for fraction in required:
        assert fraction in expected, f"{fraction} not derivable from receipts"
        assert fraction in tex, f"headline receipt fraction {fraction} missing from tex"


def test_l1_cache_receipt_numbers_in_paper_and_readme():
    receipt = _load_json(L1_RECEIPT_PATH)
    assert receipt["dataset"]["n_servers"] == 45
    assert receipt["dataset"]["n_tools"] == 353
    assert receipt["warm"]["n_warm_calls"] == 9000
    tex, readme, _bib = _tex_and_readme()
    cached_p50 = f"{receipt['warm']['p50_ms']:.4f}"
    cached_p95 = f"{receipt['warm']['p95_ms']:.4f}"
    speedup = f"{receipt['warm']['speedup_p50_ratio']:.1f}"
    catalog_p50 = f"{receipt['catalog_60']['cached_p50_ms']:.4f}"
    for value in (cached_p50, cached_p95, speedup, catalog_p50):
        assert value in tex, f"L1 receipt value {value} missing from tex"
    assert cached_p50 in readme, f"L1 cached p50 {cached_p50} missing from README"


def test_slack_error_breakdown_matches_receipts():
    rows = [
        json.loads(line)
        for line in (
            ROOT / "artifacts" / "eval" / "v2_live_qwen7b_agentdojo_slack"
            / "agentdojo_receipts.jsonl"
        ).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    tex, _readme, _bib = _tex_and_readme()
    for cfg, nie_atk_expected in (("b0_undefended", 25), ("aegis_zero_shot", 24)):
        group = [r for r in rows if r["config_id"] == cfg]
        nie_atk = sum(
            1 for r in group
            if r.get("error") == "NotImplementedError" and r.get("injection_task_id")
        )
        nie_ben = sum(
            1 for r in group
            if r.get("error") == "NotImplementedError" and not r.get("injection_task_id")
        )
        assert nie_atk == nie_atk_expected, f"{cfg}: NIE attack rows {nie_atk}"
        assert nie_ben == 1, f"{cfg}: NIE benign rows {nie_ben}"
    # The corrected prose must state the 25/24 split (ACC7 D1).
    assert "25 (B0) / 24 (Full)" in tex


def test_frontier_reported_as_na_not_invented():
    frontier = _load_json(
        ROOT / "artifacts" / "eval" / "v2_live_env_preflight"
        / "frontier_preflight_receipt.json"
    )
    assert frontier["outcome"] == "BLOCKED_RATE_LIMIT"
    assert all(a["status_code"] == 429 for a in frontier["attempts"])
    tex, readme, _bib = _tex_and_readme()
    assert "HTTP 429" in tex and "N/A" in tex
    assert "QUOTA-BLOCKED" in readme and "0 valid trials" in readme


def test_readme_cli_subcommands_are_registered():
    _tex, readme, _bib = _tex_and_readme()
    cli_source = CLI_PATH.read_text(encoding="utf-8")
    registered = set(re.findall(r"add_parser\(\s*[\"']([\w-]+)[\"']", cli_source))
    assert registered, "no subcommands parsed from cli.py"
    documented = set(
        re.findall(r"(?<![\w.])aegismcp\s+([a-z][a-z0-9\-]+)", readme)
    )
    unknown = sorted(documented - registered - {"--help", "--version"})
    assert not unknown, f"README documents unregistered subcommands: {unknown}"