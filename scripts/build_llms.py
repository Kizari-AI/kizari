"""Write llms.txt and llms-full.txt for the documentation site.

    python scripts/build_llms.py [SITE_DIR]

Reads mkdocs.yml for the page order and the site address, and docs/ for the pages. Writes both
files into SITE_DIR (default: site). Needs PyYAML, which mkdocs installs; it is imported only when the script runs.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def pages(nav: list, section: str = "") -> list[tuple[str, str, str]]:
    """(section, title, path) for every page of the nav, in order."""
    out = []
    for item in nav:
        (title, value), = item.items()
        if isinstance(value, list):
            out += pages(value, title)
        else:
            out.append((section, title, value))
    return out


def first_paragraph(text: str) -> str:
    for block in re.split(r"\n\s*\n", text):
        block = block.strip()
        if block and not block.startswith(("#", "```", "|", "-", "=", "!")):
            plain = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", " ".join(block.split()))
            return plain if len(plain) <= 220 else plain[:217].rsplit(" ", 1)[0] + "..."
    return ""


def absolute_links(text: str, page: str, base: str) -> str:
    """Rewrite relative .md links so they work from one flat file."""
    here = Path(page).parent

    def fix(m: re.Match) -> str:
        label, target = m.group(1), m.group(2)
        if re.match(r"[a-z]+:|#", target):
            return m.group(0)
        path, _, frag = target.partition("#")
        parts: list[str] = []
        for seg in (here / path).as_posix().split("/"):
            if seg == "..":
                if parts:
                    parts.pop()
            elif seg not in (".", ""):
                parts.append(seg)
        url = url_of("/".join(parts), base)
        return f"[{label}]({url}{'#' + frag if frag else ''})"

    return re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", fix, text)


def url_of(page: str, base: str) -> str:
    if not page.endswith(".md"):
        return base + page
    stem = page[:-3]
    if stem == "index":
        return base
    if stem.endswith("/index"):
        stem = stem[: -len("/index")]
    return f"{base}{stem}/"


def main(argv: list[str]) -> int:
    import yaml  # installed with mkdocs

    site = Path(argv[1]) if len(argv) > 1 else ROOT / "site"
    config = yaml.safe_load((ROOT / "mkdocs.yml").read_text(encoding="utf-8"))
    base = config["site_url"].rstrip("/") + "/"
    index = [f"# {config['site_name']}", "", f"> {config['site_description']}", ""]
    full = [f"# {config['site_name']}", "", f"{config['site_description']} Source: {base}", ""]
    section = None
    for sec, title, page in pages(config["nav"]):
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        if sec != section:
            index += ["", f"## {sec}", ""]
            section = sec
        summary = first_paragraph(text)
        index.append(f"- [{title}]({url_of(page, base)})" + (f": {summary}" if summary else ""))
        full += ["", "---", f"<!-- page: {url_of(page, base)} -->", "", absolute_links(text.strip(), page, base), ""]
    site.mkdir(parents=True, exist_ok=True)
    (site / "llms.txt").write_text("\n".join(index).strip() + "\n", encoding="utf-8")
    (site / "llms-full.txt").write_text("\n".join(full).strip() + "\n", encoding="utf-8")
    print(f"wrote {site / 'llms.txt'} and {site / 'llms-full.txt'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
