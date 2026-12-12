"""Trace importers (F3): OpenTelemetry GenAI spans, LangSmith runs, Langfuse traces.

Every imported run is unsigned third-party evidence. Its chain is built at
import time, and its run.start, gap and run.end events say so.

Other packages can add import sources through the ``kizari.importers``
entry point group. Each entry point names an :class:`ImportSource`. The
built-in sources cannot be replaced.
"""

from .base import CORE_TYPES, EVIDENCE_LABEL, ImportedRun, ImportSource, ImportSourceError
from .langfuse import import_langfuse, import_langfuse_file
from .langsmith import import_langsmith, import_langsmith_file
from .otel import import_otel, import_otel_file

IMPORTERS = {
    "otel": import_otel_file,
    "langsmith": import_langsmith_file,
    "langfuse": import_langfuse_file,
}

ENTRY_POINT_GROUP = "kizari.importers"


def import_sources(*, warn=None) -> dict[str, ImportSource]:
    """Built-in sources plus any installed through the entry point group.

    A plugin that fails to load is skipped; ``warn`` (if given) receives a
    one-line message for it.
    """
    sources = {name: ImportSource(name=name, import_file=fn) for name, fn in IMPORTERS.items()}
    from importlib.metadata import entry_points

    for ep in sorted(entry_points(group=ENTRY_POINT_GROUP), key=lambda e: e.name):
        if ep.name in sources:
            if warn:
                warn(f"import source {ep.name!r} from {ep.value} ignored: the name is built in")
            continue
        try:
            src = ep.load()
        except Exception as e:  # a broken plugin must not break the verifier
            if warn:
                warn(f"import source {ep.name!r} could not be loaded: {e}")
            continue
        if not isinstance(src, ImportSource) or src.name != ep.name:
            if warn:
                warn(f"import source {ep.name!r} from {ep.value} is not an ImportSource named {ep.name!r}")
            continue
        sources[ep.name] = src
    return sources


__all__ = [
    "CORE_TYPES",
    "ENTRY_POINT_GROUP",
    "EVIDENCE_LABEL",
    "IMPORTERS",
    "ImportSource",
    "ImportSourceError",
    "ImportedRun",
    "import_langfuse",
    "import_langfuse_file",
    "import_langsmith",
    "import_langsmith_file",
    "import_otel",
    "import_otel_file",
    "import_sources",
]
