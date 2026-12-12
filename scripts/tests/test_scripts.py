"""The release check scripts never delete files they did not create."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


check_dist = _load("check_dist")
clean_machine = _load("clean_machine")


def _sentinel(d: Path) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    f = d / "keep.txt"
    f.write_text("not yours")
    return f


def test_build_refuses_a_directory_with_files_and_leaves_it_alone(tmp_path, monkeypatch):
    keep = _sentinel(tmp_path / "dist")
    ran = []
    monkeypatch.setattr(check_dist, "run", lambda *a, **k: ran.append(a))
    with pytest.raises(SystemExit, match="not an empty directory"):
        check_dist.build(tmp_path / "dist")
    assert keep.read_text() == "not yours" and ran == []


def test_build_refuses_a_file_and_a_path_inside_the_checkout(tmp_path):
    f = tmp_path / "dist"
    f.write_text("a file")
    with pytest.raises(SystemExit):
        check_dist.prepare_destination(f)
    assert f.read_text() == "a file"
    with pytest.raises(SystemExit, match="inside the checkout"):
        check_dist.prepare_destination(check_dist.ROOT / "dist-here")
    assert not (check_dist.ROOT / "dist-here").exists()


def test_a_failed_build_leaves_files_next_to_it(tmp_path, monkeypatch):
    keep = _sentinel(tmp_path)

    def fail(*a, **k):
        raise SystemExit("build step failed")

    monkeypatch.setattr(check_dist, "run", fail)
    with pytest.raises(SystemExit, match="build step failed"):
        check_dist.build(tmp_path / "new-dist")
    assert keep.read_text() == "not yours"


def test_an_empty_or_new_destination_is_accepted(tmp_path):
    (tmp_path / "empty").mkdir()
    for d in (tmp_path / "empty", tmp_path / "new" / "dist"):
        out = check_dist.prepare_destination(d)
        assert sorted(p.name for p in out.iterdir()) == ["js", "python"]


def test_clean_machine_make_refuses_a_directory_with_files(tmp_path):
    keep = _sentinel(tmp_path / "evidence")
    with pytest.raises(SystemExit, match="not an empty directory"):
        clean_machine.make(tmp_path / "evidence")
    assert keep.read_text() == "not yours"


def test_clean_machine_check_changes_nothing_in_its_input(tmp_path):
    pytest.importorskip("kizari")
    out = tmp_path / "evidence"
    clean_machine.make(out)
    keep = _sentinel(out / "work")
    before = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}
    clean_machine.check(out, anchor=False)
    after = {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}
    assert after == before and keep.read_text() == "not yours"
