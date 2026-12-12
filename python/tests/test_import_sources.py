"""Import sources: built-ins, plugins through the kizari.importers entry point group."""

from __future__ import annotations

import importlib.metadata as md
import json
from pathlib import Path

import pytest

from kizari.cli import main
from kizari.importers import IMPORTERS, ImportSource, ImportSourceError, import_sources
from kizari.importers.otel import import_otel


class EP:
    def __init__(self, name, value, obj=None, exc=None):
        self.name, self.value, self._obj, self._exc = name, value, obj, exc

    def load(self):
        if self._exc:
            raise self._exc
        return self._obj


def _with(monkeypatch, *eps):
    monkeypatch.setattr(md, "entry_points", lambda group=None: [e for e in eps if group == "kizari.importers"])


def test_open_package_has_only_file_based_sources(monkeypatch):
    _with(monkeypatch)
    assert sorted(import_sources()) == ["langfuse", "langsmith", "otel"] == sorted(IMPORTERS)
    assert not any(s.pull for s in import_sources().values())


def test_plugin_source_is_used_by_the_cli(monkeypatch, tmp_path, capsys):
    otel = json.loads((Path(__file__).parent / "fixtures" / "otel_genai.json").read_text())
    pulled = []

    def pull(args):
        pulled.append(args.example_flag)
        return import_otel(otel)

    def add(p):
        p.add_argument("--example-flag", help="example: a plugin option")

    src = ImportSource(name="example", import_file=lambda path: import_otel(otel), pull=pull, add_arguments=add,
                       description="For example without FILE, the runs are pulled.")
    _with(monkeypatch, EP("example", "pkg:SOURCE", src))
    assert main(["import", "example", "--example-flag", "on", "--out", str(tmp_path / "a")]) == 0
    assert pulled == ["on"]
    assert json.loads(capsys.readouterr().out)[0]["evidence"] == "unsigned third-party"
    assert main(["import", "example", "saved.json", "--out", str(tmp_path / "b")]) == 0


def test_plugin_errors_are_reported_not_raised(monkeypatch, capsys):
    def pull(args):
        raise ImportSourceError("bad key")

    _with(monkeypatch, EP("example", "pkg:SOURCE", ImportSource(name="example", import_file=list, pull=pull)))
    assert main(["import", "example"]) == 2
    assert "example: bad key" in capsys.readouterr().err


def test_broken_or_wrong_plugins_are_skipped(monkeypatch):
    warnings = []
    _with(monkeypatch,
          EP("broken", "pkg:SOURCE", exc=ImportError("no module")),
          EP("otel", "evil:SOURCE", ImportSource(name="otel", import_file=list)),
          EP("misnamed", "pkg:SOURCE", ImportSource(name="other", import_file=list)),
          EP("notasource", "pkg:SOURCE", object()))
    sources = import_sources(warn=warnings.append)
    assert sorted(sources) == ["langfuse", "langsmith", "otel"]
    assert sources["otel"].import_file is IMPORTERS["otel"]
    assert len(warnings) == 4


def test_file_sources_still_need_a_file(monkeypatch, capsys):
    _with(monkeypatch)
    assert main(["import", "otel"]) == 2
    assert "kizari import otel FILE" in capsys.readouterr().err


def test_unknown_source_is_refused(monkeypatch):
    _with(monkeypatch)
    with pytest.raises(SystemExit):
        main(["import", "not-a-source", "x.json"])


EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "reconcile" / "runs"


def _verify_example():
    key = (EXAMPLES / "fixture-key.txt").read_text().strip()
    return main(["verify", str(EXAMPLES / "refund-b2210"), "--key", key])


def test_other_commands_never_load_plugins(monkeypatch):
    def boom(group=None):
        raise AssertionError("entry points read outside `kizari import`")

    monkeypatch.setattr(md, "entry_points", boom)
    assert _verify_example() == 0


def _clashing(p):
    p.add_argument("--out", help="clashes with the import command's own option")


def _failing(p):
    raise RuntimeError("plugin setup failed")


def _short_help(p):
    p.add_argument("-h", "--host", help="clashes with -h for help")


def _required(p):
    p.add_argument("--project", required=True, help="required, but only for this source")


OTEL = Path(__file__).parent / "fixtures" / "otel_genai.json"


def _bad_plugins(monkeypatch):
    _with(monkeypatch,
          EP("clash", "pkg:SOURCE", ImportSource(name="clash", import_file=list, add_arguments=_clashing)),
          EP("fails", "pkg:SOURCE", ImportSource(name="fails", import_file=list, add_arguments=_failing)),
          EP("hosty", "pkg:SOURCE", ImportSource(name="hosty", import_file=list, add_arguments=_short_help)),
          EP("needs", "pkg:SOURCE", ImportSource(name="needs", import_file=lambda path: [], add_arguments=_required)),
          EP("twin", "pkg:SOURCE", ImportSource(name="twin", import_file=lambda path: [],
                                                add_arguments=lambda p: p.add_argument("--project"))))


def test_bad_plugin_options_do_not_affect_other_sources_or_commands(monkeypatch, tmp_path, capsys):
    _bad_plugins(monkeypatch)
    assert _verify_example() == 0
    capsys.readouterr()
    # Built-in import with every bad plugin installed: no clash, no foreign required flag.
    assert main(["import", "otel", str(OTEL), "--out", str(tmp_path / "a")]) == 0
    assert json.loads(capsys.readouterr().out)[0]["evidence"] == "unsigned third-party"
    # Help still works and lists every source.
    with pytest.raises(SystemExit) as e:
        main(["import", "--help"])
    assert e.value.code == 0
    out = capsys.readouterr().out
    assert all(n in out for n in ("clash", "fails", "hosty", "needs", "otel", "twin"))


@pytest.mark.parametrize("name", ["clash", "fails", "hosty"])
def test_a_plugin_whose_options_fail_is_reported_when_selected(monkeypatch, tmp_path, capsys, name):
    _bad_plugins(monkeypatch)
    assert main(["import", name, "x.json", "--out", str(tmp_path / "b")]) == 2
    assert f"source {name!r} could not register its options" in capsys.readouterr().err


def test_a_required_plugin_option_is_enforced_only_for_that_source(monkeypatch, tmp_path, capsys):
    _bad_plugins(monkeypatch)
    with pytest.raises(SystemExit) as e:
        main(["import", "needs", "x.json", "--out", str(tmp_path / "c")])
    assert e.value.code == 2 and "--project" in capsys.readouterr().err
    # registered and parsed; it imports nothing, which the command reports with exit 1
    assert main(["import", "needs", "x.json", "--project", "p1", "--out", str(tmp_path / "d")]) == 1
    # the source is found wherever it sits among the options
    assert main(["import", "--out", str(tmp_path / "f"), "needs", "x.json", "--project", "p1"]) == 1
    # another plugin may use the same option name, because only the selected source registers
    assert main(["import", "twin", "x.json", "--project", "p2", "--out", str(tmp_path / "e")]) == 1
