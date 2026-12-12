"""Turn arbitrary agent objects into canonical payload bytes."""

from __future__ import annotations

import base64
import dataclasses
import datetime as _dt
import decimal
import enum
import math
import uuid
from typing import Any

from ..canonical import canonical_bytes

_MAX_DEPTH = 64


def to_jsonable(obj: Any, _depth: int = 0) -> Any:
    if _depth > _MAX_DEPTH:
        return {"$truncated": "max depth"}
    if obj is None or isinstance(obj, (bool, str)):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else {"$float": repr(obj)}
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v, _depth + 1) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        items = sorted(obj, key=repr) if isinstance(obj, (set, frozenset)) else obj
        return [to_jsonable(v, _depth + 1) for v in items]
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return {"$bytes": base64.b64encode(bytes(obj)).decode("ascii")}
    if isinstance(obj, (_dt.datetime, _dt.date, _dt.time)):
        return obj.isoformat()
    if isinstance(obj, (decimal.Decimal, uuid.UUID)):
        return str(obj)
    if isinstance(obj, enum.Enum):
        return to_jsonable(obj.value, _depth + 1)
    dump = getattr(obj, "model_dump", None)  # pydantic v2, OpenAI and Anthropic SDK objects
    if callable(dump):
        try:
            return to_jsonable(dump(mode="json"), _depth + 1)
        except TypeError:
            return to_jsonable(dump(), _depth + 1)
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return to_jsonable(dataclasses.asdict(obj), _depth + 1)
    to_dict = getattr(obj, "to_dict", None) or getattr(obj, "dict", None)
    if callable(to_dict):
        try:
            return to_jsonable(to_dict(), _depth + 1)
        except Exception:
            pass
    return {"$repr": repr(obj)[:2000], "$type": f"{type(obj).__module__}.{type(obj).__qualname__}"}


def encode_payload(payload: Any, redactor: Any, event_type: str) -> bytes:
    value = to_jsonable(payload)
    if redactor is not None:
        value = redactor.apply(event_type, value)
    return canonical_bytes(value)
