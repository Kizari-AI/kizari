"""Kizari: tamper-evident records of AI agent runs."""

from .canonical import canonical_bytes, hash_obj, sha256_hex
from .crypto import LocalSigner, PublicKey, Signer
from .events import (
    EVENT_TYPES,
    SCHEMA_VERSION,
    MemoryBlobStore,
    RunWriter,
    event_hash,
    genesis_hash,
)
from .verify import Issue, VerificationResult, verify_run
from .recorder import (
    FileSink,
    HttpSink,
    MemorySink,
    Recorder,
    RecorderUnavailable,
    Redactor,
    capture_nondeterminism,
    current_run,
    get_recorder,
    init,
    record_approval,
    record_memory,
    record_retrieval,
    record_tool,
    run,
    wrap,
)
from .recorder import now, random, randint, uuid4  # noqa: A004 - deliberate names

from ._version import __version__

__all__ = [
    "FileSink",
    "HttpSink",
    "MemorySink",
    "Recorder",
    "RecorderUnavailable",
    "Redactor",
    "capture_nondeterminism",
    "current_run",
    "get_recorder",
    "init",
    "now",
    "randint",
    "random",
    "record_approval",
    "record_memory",
    "record_retrieval",
    "record_tool",
    "run",
    "uuid4",
    "wrap",
    "EVENT_TYPES",
    "SCHEMA_VERSION",
    "Issue",
    "LocalSigner",
    "MemoryBlobStore",
    "PublicKey",
    "RunWriter",
    "Signer",
    "VerificationResult",
    "canonical_bytes",
    "event_hash",
    "genesis_hash",
    "hash_obj",
    "sha256_hex",
    "verify_run",
]
