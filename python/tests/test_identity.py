"""Environment, instance and group labels on run.start, and ids that carry a per session part."""

from __future__ import annotations

import json
import logging

import pytest

from kizari.identity import IdentityError, clean_groups, read_groups, read_label, suffix_hint
from kizari.recorder import MemorySink, Recorder


def _start(sink: MemorySink) -> dict:
    events = next(iter(sink.runs.values()))
    return json.loads(sink.blobs[events[0]["payload_hash"]])


def _record(**kwargs) -> dict:
    sink = MemorySink()
    rec = Recorder(agent_id=kwargs.pop("agent_id", "refund-bot"), sink=sink, **kwargs.pop("recorder", {}))
    with rec.run(trigger="t", **kwargs):
        pass
    rec.flush()
    rec.shutdown()
    return _start(sink)


def test_a_run_without_the_fields_is_unchanged():
    start = _record()
    assert not {"environment", "instance", "groups"} & set(start)


def test_the_fields_are_recorded_and_a_run_may_name_its_own_instance():
    start = _record(recorder={"environment": "production", "instance": "pod-7", "groups": ["Refunds", "refunds", "eu"]},
                    instance="session-42")
    assert start["environment"] == "production"
    assert start["instance"] == "session-42"
    assert start["groups"] == ["refunds", "eu"]
    assert start["agent_id"] == "refund-bot"


@pytest.mark.parametrize("bad", [{"groups": ["has space"]}, {"environment": "-x"}, {"instance": 7},
                                 {"environment": "production\n"}, {"instance": "pod-1\n"}, {"groups": ["refunds\n"]},
                                 {"groups": [f"g{i}" for i in range(11)]}])
def test_a_bad_value_is_refused_when_the_recorder_is_made(bad):
    with pytest.raises(IdentityError):
        Recorder(agent_id="a", **bad)


def test_a_bad_per_run_value_is_refused_before_anything_is_recorded():
    rec = Recorder(agent_id="a", sink=MemorySink())
    with pytest.raises(IdentityError):
        rec.start_run(groups=["no spaces allowed"])
    rec.shutdown()


@pytest.mark.parametrize("agent_id, tail", [
    ("acme-synthetic-issue-0c8a88312389", "0c8a88312389"),
    ("bot-123e4567-e89b-12d3-a456-426614174000", "123e4567-e89b-12d3-a456-426614174000"),
    ("support_agent_20261221", "20261221"),
    ("refund-bot", None), ("support-agent-v2", None), ("deadbeefcafe", None), ("agent-cafebabe", None),
])
def test_suffix_hint(agent_id, tail):
    assert suffix_hint(agent_id) == tail


def test_the_recorder_warns_once_about_a_suffix(caplog):
    with caplog.at_level(logging.WARNING, logger="kizari"):
        Recorder(agent_id="acme-synthetic-issue-0c8a88312389").shutdown()
        Recorder(agent_id="refund-bot").shutdown()
    notes = [r.message for r in caplog.records if "looks like a per session" in r.message]
    assert len(notes) == 1 and "instance=" in notes[0] and "customer=" in notes[0]


def test_the_store_side_readers_never_raise():
    assert read_label("production") == "production"
    assert read_label({"x": 1}) is None and read_label("") is None and read_label("production\n") is None
    assert read_groups(["refunds\n"]) is None
    assert read_groups(["A", "b"]) == ["a", "b"]
    assert read_groups("bad group") is None and read_groups([]) is None and read_groups(None) is None
    assert clean_groups("refunds") == ("refunds",)
