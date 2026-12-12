"""Shared run builder for the kizari tests."""

import itertools

from kizari import RunWriter


def _clock():
    counter = itertools.count()
    return lambda: f"2026-12-14T10:00:{next(counter):02d}.000Z"


def build_run(signer=None, run_id="01JFRUN0000000000000000001", n_tools=3):
    ids = (f"01JFEVT{n:019d}" for n in itertools.count())
    w = RunWriter(actor="agent:demo@0.1", signer=signer, run_id=run_id,
                  clock=_clock(), id_factory=lambda: next(ids))
    w.append("run.start", {"agent_id": "demo", "agent_version": "0.1", "trigger": "test"})
    w.append("config.snapshot", {"system_prompt": "be careful", "model": "m", "permissions": ["refund:standard"]})
    for k in range(n_tools):
        req = w.append("model.request", {"provider": "p", "model": "m", "messages": [{"role": "user", "content": f"q{k}"}]})
        w.append("model.response", {"provider": "p", "model": "m", "response": {"tool": "lookup"}}, parent_id=req["event_id"])
        call = w.append("tool.call", {"tool": "lookup", "args": {"k": k}}, actor="agent:demo@0.1")
        w.append("tool.result", {"tool": "lookup", "result": {"v": k * 1.5}}, actor="tool:lookup", parent_id=call["event_id"])
    w.append("nondeterminism", {"kind": "clock", "value": "2026-12-14T10:00:00Z"})
    w.append("run.end", {"outcome": "ok"})
    return w
