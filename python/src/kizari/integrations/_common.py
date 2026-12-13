"""Helpers shared by the framework integrations."""

from __future__ import annotations

import json
import math
from decimal import Decimal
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


def _exact_float(token: str) -> Any:
    """A float when the recorder would write the same number; else the original text in a marker."""
    value = float(token)
    # json.dumps writes repr(value); keep the float only if that names the value the text names.
    if math.isfinite(value) and Decimal(token) == Decimal(repr(value)):
        return value
    return {"$number": token}


def parse_json(value: Any) -> Any:
    """Tool arguments often arrive as JSON text; parse them without changing any value.

    The structure is kept so redaction still sees every field. Integers are exact in Python
    already; a decimal that a float cannot hold exactly (0.10000000000000001, 1e400) becomes
    ``{"$number": "<the original text>"}``. Text that is not JSON is kept as is.
    """
    if isinstance(value, str):
        try:
            return json.loads(value, parse_float=_exact_float, parse_constant=lambda t: {"$number": t})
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
