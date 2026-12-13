"""Helpers shared by the framework integrations."""

from __future__ import annotations

import json
import logging
from typing import Any

from ..recorder.core import Run, current_run

log = logging.getLogger("kizari")


def target_run(explicit: Run | None) -> Run | None:
    """The run to write to: the one given, else the run current in this context.

    A run that has already ended is treated as absent, so late callbacks from
    a framework never raise into the agent.
    """
    run = explicit if explicit is not None else current_run()
    if run is None or run.closed:
        return None
    return run


def parse_json(value: Any) -> Any:
    """Tool arguments often arrive as JSON text; keep the parsed value when it parses."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def approver_actor(approver: str) -> str:
    """Same actor rule as ``record_approval``: a bare name is a human."""
    return approver if ":" in approver else f"human:{approver}"


def check_approver(approver: str) -> str:
    if not isinstance(approver, str) or not approver.strip():
        raise ValueError("approver must name who decides, for example 'human:ops@example.com' or 'policy:refunds'")
    return approver
