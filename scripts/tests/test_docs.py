"""The documentation stays true to the package: its pages exist, its quick start runs as written,
and it names no command the CLI does not have."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
NAV_PAGE = re.compile(r":\s*([\w./-]+\.md)\s*$", re.M)

spec = importlib.util.spec_from_file_location("build_llms", ROOT / "scripts" / "build_llms.py")
build_llms = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_llms)


def _pages() -> list[Path]:
    return sorted(DOCS.rglob("*.md"))


def _kizari(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "kizari.cli", *args], cwd=cwd, capture_output=True, text=True)


def test_nav_and_pages_agree():
    nav = set(NAV_PAGE.findall((ROOT / "mkdocs.yml").read_text(encoding="utf-8")))
    on_disk = {p.relative_to(DOCS).as_posix() for p in _pages()}
    assert nav == on_disk, f"only in nav: {sorted(nav - on_disk)}; only on disk: {sorted(on_disk - nav)}"


def test_relative_links_point_at_pages():
    missing = []
    for page in _pages():
        for target in re.findall(r"\]\(([^)\s]+)\)", page.read_text(encoding="utf-8")):
            if re.match(r"[a-z]+:|#", target):
                continue
            if not (page.parent / target.split("#")[0]).resolve().is_file():
                missing.append(f"{page.relative_to(DOCS)} -> {target}")
    assert not missing, missing


def test_no_em_dashes():
    bad = [p.relative_to(DOCS).as_posix() for p in _pages() if "—" in p.read_text(encoding="utf-8")]
    assert not bad, bad


def test_python_quick_start_runs_as_written_and_tampering_fails(tmp_path):
    text = (DOCS / "quickstart.md").read_text(encoding="utf-8")
    (tmp_path / "quickstart.py").write_text(re.search(r"```python\n(.*?)```", text, re.S).group(1))
    made = _kizari("keygen", "agent.key", cwd=tmp_path)
    assert made.returncode == 0, made.stderr
    pub = made.stdout.strip()
    assert pub.startswith("ed25519:")
    ran = subprocess.run([sys.executable, "quickstart.py"], cwd=tmp_path, capture_output=True, text=True)
    assert ran.returncode == 0, ran.stderr
    run_dir = f"runs/{ran.stdout.strip()}"

    ok = _kizari("verify", run_dir, "--key", pub, cwd=tmp_path)
    assert ok.returncode == 0 and "5 events" in ok.stdout, ok.stdout + ok.stderr
    assert _kizari("bundle", run_dir, "--key", pub, "--no-anchor", "--out", "case.zip", cwd=tmp_path).returncode == 0
    assert _kizari("verify", "case.zip", "--key", pub, cwd=tmp_path).returncode == 0

    # A legitimate run verifies; the same run with one character changed must not.
    events = tmp_path / run_dir / "events.jsonl"
    lines = events.read_text().splitlines()
    assert '"seq":1' in lines[1]
    lines[1] = lines[1].replace('"seq":1', '"seq":7')
    events.write_text("\n".join(lines) + "\n")
    bad = _kizari("verify", run_dir, "--key", pub, cwd=tmp_path)
    assert bad.returncode != 0 and "FAILED" in bad.stdout, bad.stdout + bad.stderr


def test_docs_name_only_commands_the_cli_has():
    help_text = _kizari("--help", cwd=ROOT).stdout
    real = set(re.search(r"\{([a-z,-]+)\}", help_text).group(1).split(",")) | {"replay", "sign", "review"}
    named = set()
    for page in _pages():
        for block in re.findall(r"```(?:bash|text)?\n(.*?)```", page.read_text(encoding="utf-8"), re.S):
            named |= set(re.findall(r"(?:^|[|;&(]\s*|sudo -u kizari )kizari ([a-z][a-z-]+)", block, re.M))
    assert named, "no commands found: the pattern no longer matches the docs"
    assert named <= real, f"commands in the docs that the CLI does not have: {sorted(named - real)}"


def test_llms_links_are_absolute_and_page_addresses_match_the_site():
    base = "https://docs.example/"
    assert build_llms.url_of("index.md", base) == base
    assert build_llms.url_of("guides/keys.md", base) == base + "guides/keys/"
    text = "See [keys](../guides/keys.md#rotation), [home](../index.md), [x](https://x.example/) and [top](#top)."
    out = build_llms.absolute_links(text, "hosted/overview.md", base)
    assert "(https://docs.example/guides/keys/#rotation)" in out
    assert "[home](https://docs.example/)" in out
    assert "(https://x.example/)" in out and "(#top)" in out
    nav = [{"Start": [{"Overview": "index.md"}]}, {"Guides": [{"Keys": "guides/keys.md"}]}]
    assert build_llms.pages(nav) == [("Start", "Overview", "index.md"), ("Guides", "Keys", "guides/keys.md")]
