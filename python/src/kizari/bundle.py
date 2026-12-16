"""Evidence bundles: one file per case that anyone can verify offline.

A bundle is a zip archive with this layout::

    manifest.json            what the bundle holds, with a hash of every file
    manifest.sig             optional exporter signature over the bundle hash
    keys.json                public keys for the signing key ids in the runs
    runs/<run_id>/events.jsonl
    blobs/<hex>              payloads, content addressed by sha256
    anchors/<anchor_id>.json external timestamps with a Merkle proof per run (F7)
    exhibits/<hex>           format 0.2: imported evidence, byte for byte (kizari.sealed)
    findings/<id>.json       format 0.2: a rule's result with the input it was computed from

The bundle hash is the sha256 of the canonical bytes of ``manifest.json``.
The manifest lists the sha256 of every other file, so the bundle hash
commits to the whole bundle. Reports (F11) cite this hash.

Verification needs nothing but this package. It checks, in order:

1. the archive is well formed: no path tricks, no duplicate or unlisted
   files, nothing past the size limits;
2. every file matches the hash in the manifest;
3. the exporter signature, when present;
4. every run, with :func:`kizari.verify.verify_run`, against the head hash
   and event count in the manifest;
5. that each run is what the manifest says it is (signed or unsigned
   third-party evidence);
6. every anchor: its RFC 3161 timestamps against pinned public roots, and
   each run's Merkle proof against the run's events (see :mod:`kizari.anchor`);
7. in format 0.2, every exhibit and its first sealing time, and every
   finding, recomputed from the bundled runs and exhibits (see
   :mod:`kizari.sealed`).

Format 0.1 bundles stay readable. A bundle that seals no exhibits or
findings is still written as 0.1, byte for byte as before.

Public keys inside a bundle are only as trustworthy as the bundle. When
no trusted keys are supplied, the verifier checks signatures against the
bundled keys and says so with a ``keys_from_bundle`` warning, so the
reader knows to compare the key ids with the ones the key owner
published.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Iterable, Iterator, Mapping, Sequence

from ._version import __version__
from .canonical import canonical_bytes, sha256_hex
from .crypto import PublicKey, Signer
from .events import SCHEMA_VERSION, event_hash
from .verify import ERROR, WARNING, Issue, VerificationResult, verify_run

FORMAT = "kizari-bundle"
FORMAT_VERSION = "0.1"          # runs only; still written when a bundle seals no exhibits or findings
FORMAT_VERSION_SEALED = "0.2"   # adds exhibits/ and findings/ (see kizari.sealed)
READABLE_VERSIONS = (FORMAT_VERSION, FORMAT_VERSION_SEALED)
# The exporter signature covers the bundle hash, and so the manifest's format_version: one context for both.
SIGNING_CONTEXT = b"kizari-bundle/0.1\n"

MANIFEST = "manifest.json"
MANIFEST_SIG = "manifest.sig"
KEYS = "keys.json"

EVIDENCE_SIGNED = "signed"
EVIDENCE_UNSIGNED = "unsigned_third_party"

_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_PATH_RE = re.compile(r"^runs/([^/]+)/events\.jsonl$")
_ANCHOR_PATH_RE = re.compile(r"^anchors/[A-Za-z0-9._-]+$")
_EXHIBIT_PATH_RE = re.compile(r"^exhibits/[0-9a-f]{64}\Z")
_FINDING_PATH_RE = re.compile(r"^findings/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json\Z")

DEFAULT_MAX_TOTAL = 8 * 1024**3       # 8 GiB uncompressed
DEFAULT_MAX_FILE = 2 * 1024**3        # 2 GiB for any one file
DEFAULT_MAX_RATIO = 200               # compression ratio that looks like a zip bomb
DEFAULT_MAX_ENTRIES = 5_000_000


class BundleError(ValueError):
    """Raised when a bundle cannot be built."""


@dataclass
class BundleRun:
    """One run to put in a bundle."""

    events: list[Mapping[str, Any]]
    blobs: Mapping[str, bytes]


@dataclass
class KeyInfo:
    public_key: PublicKey
    owner: str = "customer"
    label: str = ""
    revoked_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"key_id": self.public_key.key_id, "public_key": self.public_key.to_text(),
                "owner": self.owner, "label": self.label, "revoked_at": self.revoked_at}


# ---------------------------------------------------------------------------- writing

def _zinfo(name: str) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o444 << 16
    zi.create_system = 3
    return zi


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _events_bytes(events: Iterable[Mapping[str, Any]]) -> bytes:
    return b"".join(canonical_bytes(dict(e)) + b"\n" for e in events)


def _pack_anchors(docs: Iterable[Mapping[str, Any]], run_ids: set[str], files: dict[str, bytes]) -> list[dict]:
    from .anchor import AnchorError, read_document

    by_id: dict[str, dict] = {}
    for d in docs:
        try:
            doc = read_document(d)
        except AnchorError as e:
            raise BundleError(str(e)) from None
        aid = doc["anchor"].get("anchor_id")
        if not isinstance(aid, str) or not re.match(r"^[A-Za-z0-9._-]+$", aid):
            raise BundleError(f"bad anchor_id {aid!r}")
        cur = by_id.setdefault(aid, {"format": doc["format"], "anchor": doc["anchor"], "proofs": {}})
        if cur["anchor"] != doc["anchor"]:
            raise BundleError(f"two different anchors share the id {aid}")
        for p in doc["proofs"]:
            if isinstance(p, dict) and p.get("run_id") in run_ids:
                cur["proofs"][p["run_id"]] = p
    entries = []
    for aid in sorted(by_id):
        cur = by_id[aid]
        if not cur["proofs"]:
            continue
        path = f"anchors/{aid}.json"
        files[path] = canonical_bytes({"format": cur["format"], "anchor": cur["anchor"],
                                       "proofs": [cur["proofs"][r] for r in sorted(cur["proofs"])]})
        entries.append({"anchor_id": aid, "path": path, "merkle_root": cur["anchor"].get("merkle_root"),
                        "runs": sorted(cur["proofs"])})
    return entries


def write_bundle(
    out: str | Path | IO[bytes],
    runs: Sequence[BundleRun],
    *,
    keys: Iterable[KeyInfo | PublicKey] = (),
    case: Mapping[str, Any] | None = None,
    withheld: Mapping[str, str] | None = None,
    exporter: str = "",
    exporter_signer: Signer | None = None,
    exporter_key: PublicKey | None = None,
    created_at: str | None = None,
    allow_missing: bool = False,
    anchors: Iterable[Mapping[str, Any]] = (),
    exhibits: Sequence[Any] = (),
    findings: Sequence[Any] = (),
    prior: Sequence[tuple[str, Mapping[str, Any]]] = (),
) -> str:
    """Write a bundle and return its bundle hash.

    ``withheld`` maps payload hashes that are deliberately left out to the
    reason (for example a legal privilege claim). Any other payload a run
    references must be in that run's ``blobs``, unless ``allow_missing`` is
    set: then a missing payload is left out undeclared and the verifier
    reports it as missing. The evidence store uses that so a damaged run
    can still be exported and shown to fail, never quietly repaired. The output is byte for byte
    reproducible for the same inputs and ``created_at``.

    ``anchors`` are anchor files (:mod:`kizari.anchor`); only the proofs for
    runs in this bundle are kept.

    ``exhibits`` (:class:`kizari.sealed.Exhibit`) and ``findings``
    (:class:`kizari.sealed.FindingSpec`) make a format 0.2 bundle. Each
    finding is computed here from the bundled runs and exhibits, never taken
    from the caller. ``prior`` lists ``(bundle_hash, manifest)`` of earlier
    bundles: an exhibit already sealed there keeps its first sealing time.
    """
    withheld = dict(withheld or {})
    key_infos = [k if isinstance(k, KeyInfo) else KeyInfo(k) for k in keys]
    if exporter_signer is not None:
        if exporter_key is None:
            exporter_key = getattr(exporter_signer, "public_key", None)
        if exporter_key is None or exporter_key.key_id != exporter_signer.key_id:
            raise BundleError("exporter_key must be the public key of exporter_signer")
        if not any(k.public_key.key_id == exporter_key.key_id for k in key_infos):
            key_infos.append(KeyInfo(exporter_key, owner="exporter", label="bundle exporter"))
    by_id = {k.public_key.key_id: k for k in key_infos}

    files: dict[str, bytes] = {}
    blobs: dict[str, bytes] = {}
    run_entries = []
    seen_runs: set[str] = set()
    for r in runs:
        if not r.events:
            raise BundleError("a bundled run needs at least one event")
        run_id = r.events[0].get("run_id")
        if not isinstance(run_id, str) or "/" in run_id or run_id in (".", "..") or not run_id:
            raise BundleError(f"bad run_id {run_id!r}")
        if run_id in seen_runs:
            raise BundleError(f"run {run_id} appears twice")
        seen_runs.add(run_id)
        key_ids = sorted({e["key_id"] for e in r.events if e.get("key_id")})
        missing_keys = [k for k in key_ids if k not in by_id]
        if missing_keys:
            raise BundleError(f"run {run_id} is signed by keys not supplied: {', '.join(missing_keys)}")
        signed = all(e.get("sig") for e in r.events)
        for e in r.events:
            h = e["payload_hash"]
            if h in withheld:
                continue
            data = r.blobs.get(h)
            if data is None:
                if allow_missing:
                    continue
                raise BundleError(f"run {run_id} is missing payload {h}; supply it or list it as withheld")
            if sha256_hex(data) != h:
                raise BundleError(f"payload {h} does not match its hash")
            blobs[h] = data
        path = f"runs/{run_id}/events.jsonl"
        files[path] = _events_bytes(r.events)
        run_entries.append({
            "run_id": run_id,
            "path": path,
            "event_count": len(r.events),
            "head_hash": event_hash(r.events[-1]),
            "evidence": EVIDENCE_SIGNED if signed else EVIDENCE_UNSIGNED,
            "key_ids": key_ids,
            "started_at": r.events[0].get("ts"),
            "ended_at": r.events[-1].get("ts"),
        })
    if not run_entries:
        raise BundleError("a bundle needs at least one run")
    anchor_entries = _pack_anchors(anchors, seen_runs, files)
    created_at = created_at or _utc_now()
    sealed_version = bool(exhibits or findings)
    exhibit_entries: list[dict] = []
    finding_entries: list[dict] = []
    if sealed_version:
        from .sealed import RunView, SealError, pack

        key_map = {k.public_key.key_id: k.public_key for k in key_infos}
        views = {}
        for r in runs:
            rid = r.events[0]["run_id"]
            # A finding is computed from what the bundle will hold, never from a payload that is
            # withheld from it: its values would reach the reader inside the finding, and the
            # verifier could not recompute it.
            # Only this run's own payloads, as selected and hash checked above, are used: nothing
            # else in the caller's mapping is read or listed.
            kept = {e["payload_hash"]: blobs[e["payload_hash"]] for e in r.events if e["payload_hash"] in blobs
                    and e["payload_hash"] not in withheld}
            views[rid] = RunView(r.events, kept, _run_evidence(r, key_map, withheld, kept))
        try:
            exhibit_entries, finding_entries = pack(list(exhibits), list(findings), views, created_at,
                                                    list(prior), files)
        except SealError as e:
            raise BundleError(str(e)) from None
    for h, data in blobs.items():
        files["blobs/" + h.split(":", 1)[1]] = data
    files[KEYS] = canonical_bytes(sorted((k.as_dict() for k in key_infos), key=lambda d: d["key_id"]))

    manifest = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION_SEALED if sealed_version else FORMAT_VERSION,
        "schema_version": SCHEMA_VERSION,
        "verifier_version": __version__,
        "created_at": created_at,
        "exporter": exporter,
        "case": dict(case) if case else None,
        "runs": sorted(run_entries, key=lambda r: r["run_id"]),
        "withheld": [{"payload_hash": h, "reason": withheld[h]} for h in sorted(withheld)],
        "anchors": anchor_entries,
        "files": {name: sha256_hex(data) for name, data in sorted(files.items())},
    }
    if sealed_version:
        manifest["exhibits"] = exhibit_entries
        manifest["findings"] = finding_entries
    manifest_bytes = canonical_bytes(manifest)
    bundle_hash = sha256_hex(manifest_bytes)
    if exporter_signer is not None:
        files[MANIFEST_SIG] = canonical_bytes({
            "key_id": exporter_signer.key_id,
            "sig": exporter_signer.sign(SIGNING_CONTEXT + bundle_hash.encode()),
        })
    files[MANIFEST] = manifest_bytes

    def _write(f: IO[bytes]) -> None:
        with zipfile.ZipFile(f, "w") as z:
            for name in sorted(files):
                z.writestr(_zinfo(name), files[name])

    if isinstance(out, (str, Path)):
        with open(out, "wb") as f:
            _write(f)
    else:
        _write(out)
    return bundle_hash


def _run_evidence(r: BundleRun, key_map: Mapping[str, PublicKey], withheld: Mapping[str, str],
                  payloads: Mapping[str, bytes] | None = None) -> str:
    """The run's evidence class, decided the way :func:`verify_bundle` decides it.

    ``payloads`` are the run's payloads the bundle holds; without them the run's own mapping is read."""
    signed = all(e.get("sig") for e in r.events)
    res = verify_run(list(r.events), keys=key_map, payloads=r.blobs if payloads is None else payloads,
                     require_signatures=signed,
                     require_complete=False)
    errors = [i for i in res.issues if i.severity == ERROR and not (
        i.code == "payload_missing" and i.index is not None and r.events[i.index].get("payload_hash") in withheld)]
    if errors:
        return "unverified"
    return EVIDENCE_SIGNED if res.signed else EVIDENCE_UNSIGNED


def read_manifest(source: str | Path | IO[bytes]) -> tuple[str, dict[str, Any]]:
    """The bundle hash and manifest of a bundle, without verifying anything else."""
    with zipfile.ZipFile(source) as z:
        raw = z.read(MANIFEST)
    return sha256_hex(raw), json.loads(raw)


def bundle_bytes(runs: Sequence[BundleRun], **kwargs: Any) -> tuple[bytes, str]:
    buf = io.BytesIO()
    h = write_bundle(buf, runs, **kwargs)
    return buf.getvalue(), h


# ---------------------------------------------------------------------------- reading

@dataclass
class RunCheck:
    run_id: str
    evidence: str
    result: VerificationResult
    anchors: list = field(default_factory=list)  # kizari.anchor.RunAnchor

    @property
    def anchored_at(self) -> str | None:
        times = sorted(a.time for a in self.anchors if a.time)
        return times[0] if times else None

    @property
    def ok(self) -> bool:
        return self.result.ok


@dataclass
class BundleResult:
    bundle_hash: str | None
    format_version: str | None = None
    verifier_version: str | None = None
    case: Mapping[str, Any] | None = None
    keys_source: str = "none"
    exporter_signed: bool = False
    anchored: bool = False
    runs: list[RunCheck] = field(default_factory=list)
    withheld: list[Mapping[str, str]] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    exhibits: list = field(default_factory=list)   # kizari.sealed.ExhibitCheck
    findings: list = field(default_factory=list)   # kizari.sealed.FindingCheck

    @property
    def ok(self) -> bool:
        return not any(i.severity == ERROR for i in self.issues) and all(r.ok for r in self.runs)

    def codes(self) -> set[str]:
        out = {i.code for i in self.issues if i.severity == ERROR}
        for r in self.runs:
            out |= r.result.codes()
        return out

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bundle_hash": self.bundle_hash,
            "format_version": self.format_version,
            "made_with_verifier": self.verifier_version,
            "checked_with_verifier": __version__,
            "case": self.case,
            "keys_source": self.keys_source,
            "exporter_signed": self.exporter_signed,
            "anchored": self.anchored,
            "withheld": list(self.withheld),
            "exhibits": [e.as_dict() for e in self.exhibits],
            "findings": [f.as_dict() for f in self.findings],
            "issues": [i.__dict__ for i in self.issues],
            "runs": [{
                "run_id": r.run_id, "ok": r.ok, "evidence": r.evidence, "events": r.result.event_count,
                "head_hash": r.result.head_hash, "signed": r.result.signed,
                "anchors": [a.as_dict() for a in r.anchors], "anchored_at": r.anchored_at,
                "issues": [i.__dict__ for i in r.result.issues],
            } for r in self.runs],
        }


class _ZipBlobs(Mapping[str, bytes]):
    """Lazy view of ``blobs/`` inside the archive, read through the size guard."""

    def __init__(self, reader: "_Reader"):
        self.r = reader

    def __getitem__(self, key: str) -> bytes:
        if not isinstance(key, str) or not key.startswith("sha256:"):
            raise KeyError(key)
        name = "blobs/" + key.split(":", 1)[1]
        if name not in self.r.infos:
            raise KeyError(key)
        try:
            return self.r.read(name)
        except _EntryError:
            # Reported through the manifest hash check; to the run it is simply missing.
            raise KeyError(key) from None

    def __iter__(self) -> Iterator[str]:
        return ("sha256:" + n[6:] for n in self.r.infos if n.startswith("blobs/"))

    def __len__(self) -> int:
        return sum(1 for _ in self)


class _Reader:
    def __init__(self, z: zipfile.ZipFile, max_file: int):
        self.z = z
        self.max_file = max_file
        self.infos: dict[str, zipfile.ZipInfo] = {}

    def read(self, name: str) -> bytes:
        try:
            return self._read(name)
        except _READ_ERRORS as e:
            raise _EntryError(f"{name}: {e}") from None

    def sha256(self, name: str) -> str:
        try:
            return self._sha256(name)
        except _READ_ERRORS as e:
            raise _EntryError(f"{name}: {e}") from None

    def _read(self, name: str) -> bytes:
        info = self.infos[name]
        if info.file_size > self.max_file:
            raise _TooLarge(name)
        h = io.BytesIO()
        with self.z.open(info) as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.write(chunk)
                if h.tell() > info.file_size or h.tell() > self.max_file:
                    raise _TooLarge(name)
        return h.getvalue()

    def _sha256(self, name: str) -> str:
        info = self.infos[name]
        d = hashlib.sha256()
        n = 0
        with self.z.open(info) as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                n += len(chunk)
                if n > info.file_size or n > self.max_file:
                    raise _TooLarge(name)
                d.update(chunk)
        return "sha256:" + d.hexdigest()


class _EntryError(Exception):
    """An archive entry could not be read safely."""


class _TooLarge(_EntryError):
    pass


_READ_ERRORS = (zipfile.BadZipFile, zlib.error, OSError, EOFError, NotImplementedError, RuntimeError, ValueError)


def _safe_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return False
    parts = name.split("/")
    return all(p not in ("", ".", "..") for p in parts[:-1]) and parts[-1] not in (".", "..")


def _load_keys(raw: bytes, issues: list[Issue]) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(raw)
    except ValueError:
        issues.append(Issue(ERROR, "bad_keys_file", None, "keys.json is not valid JSON"))
        return {}
    out: dict[str, dict[str, Any]] = {}
    if not isinstance(data, list):
        issues.append(Issue(ERROR, "bad_keys_file", None, "keys.json must be a list"))
        return {}
    for entry in data:
        try:
            pk = PublicKey.from_text(entry["public_key"])
        except (KeyError, TypeError, ValueError):
            issues.append(Issue(ERROR, "bad_key", None, "keys.json holds an unreadable public key"))
            continue
        if entry.get("key_id") != pk.key_id:
            issues.append(Issue(ERROR, "key_id_mismatch", None,
                                f"key_id {entry.get('key_id')!r} does not match its public key"))
            continue
        out[pk.key_id] = {**entry, "_pk": pk}
    return out


def verify_bundle(
    source: str | Path | IO[bytes],
    *,
    trusted_keys: Iterable[PublicKey] | None = None,
    exporter_keys: Iterable[PublicKey] | None = None,
    require_signed: bool = False,
    require_exporter_signature: bool = False,
    tsa_roots: Sequence[Any] | None = None,
    extra_anchors: Iterable[Mapping[str, Any]] = (),
    prior: Iterable[str | Path | IO[bytes]] | None = None,
    max_total: int = DEFAULT_MAX_TOTAL,
    max_file: int = DEFAULT_MAX_FILE,
    max_ratio: int = DEFAULT_MAX_RATIO,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> BundleResult:
    """Verify a bundle file. Never raises on bad input; every problem becomes an issue.

    Anchors are checked against ``tsa_roots`` (default: the public roots
    pinned in this package). ``extra_anchors`` are anchor files kept outside
    the bundle, for example made after a report was signed. ``prior`` are
    earlier bundles, used to check when a sealed exhibit was first sealed.
    """
    res = BundleResult(bundle_hash=None)
    issues = res.issues

    def err(code: str, msg: str) -> BundleResult:
        issues.append(Issue(ERROR, code, None, msg))
        return res

    try:
        z = zipfile.ZipFile(source)
    except (*_READ_ERRORS, struct.error, UnicodeDecodeError) as e:
        return err("not_a_bundle", f"cannot open archive: {e}")
    with z:
        reader = _Reader(z, max_file)
        infos = z.infolist()
        if len(infos) > max_entries:
            return err("too_many_files", f"archive has {len(infos)} entries")
        total = 0
        for info in infos:
            name = info.filename
            if info.is_dir():
                if not _safe_name(name.rstrip("/") + "/x"):
                    return err("unsafe_path", f"unsafe path {name!r}")
                continue
            if not _safe_name(name):
                return err("unsafe_path", f"unsafe path {name!r}")
            if name in reader.infos:
                return err("duplicate_file", f"{name} appears twice in the archive")
            if info.flag_bits & 0x1:
                return err("encrypted_entry", f"{name} is encrypted")
            if info.file_size > max_file:
                return err("file_too_large", f"{name} is {info.file_size} bytes")
            if info.compress_size and info.file_size / info.compress_size > max_ratio and info.file_size > 1 << 20:
                return err("suspicious_compression", f"{name} expands {info.file_size // info.compress_size}x")
            total += info.file_size
            if total > max_total:
                return err("bundle_too_large", "archive expands past the size limit")
            reader.infos[name] = info

        if MANIFEST not in reader.infos:
            return err("manifest_missing", "manifest.json not found")
        try:
            manifest_raw = reader.read(MANIFEST)
            manifest = json.loads(manifest_raw)
        except _TooLarge:
            return err("file_too_large", "manifest.json is too large")
        except _EntryError as e:
            return err("file_unreadable", str(e))
        except ValueError:
            return err("bad_manifest", "manifest.json is not valid JSON")
        if not isinstance(manifest, dict):
            return err("bad_manifest", "manifest.json must be an object")
        res.bundle_hash = sha256_hex(manifest_raw)
        try:
            if canonical_bytes(manifest) != manifest_raw:
                issues.append(Issue(WARNING, "manifest_not_canonical", None,
                                    "manifest.json is not in canonical form; the bundle hash covers its exact bytes"))
        except ValueError:
            return err("bad_manifest", "manifest.json holds values that cannot be canonical")
        if manifest.get("format") != FORMAT:
            return err("bad_format", f"format is {manifest.get('format')!r}, expected {FORMAT!r}")
        res.format_version = manifest.get("format_version")
        res.verifier_version = manifest.get("verifier_version")
        if res.format_version not in READABLE_VERSIONS:
            return err("unsupported_version",
                       f"bundle format {res.format_version!r}; this verifier reads {', '.join(READABLE_VERSIONS)}")
        sealed_version = res.format_version == FORMAT_VERSION_SEALED
        if not sealed_version and (manifest.get("exhibits") or manifest.get("findings")):
            return err("bad_manifest", "a format 0.1 bundle cannot hold exhibits or findings")
        res.case = manifest.get("case") if isinstance(manifest.get("case"), dict) else None

        # 2. every file is listed, present and matches its hash
        listed = manifest.get("files")
        if not isinstance(listed, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in listed.items()):
            return err("bad_manifest", "manifest.files must map paths to hashes")
        for name in reader.infos:
            if name in (MANIFEST, MANIFEST_SIG):
                continue
            if name not in listed:
                issues.append(Issue(ERROR, "unlisted_file", None, f"{name} is not listed in the manifest"))
        for name, expected in sorted(listed.items()):
            if name in (MANIFEST, MANIFEST_SIG):
                issues.append(Issue(ERROR, "bad_manifest", None, f"manifest must not list {name}"))
                continue
            if name not in reader.infos:
                issues.append(Issue(ERROR, "file_missing", None, f"{name} is listed but not in the archive"))
                continue
            try:
                actual = reader.sha256(name)
            except _TooLarge:
                issues.append(Issue(ERROR, "file_too_large", None, f"{name} expands past its declared size"))
                continue
            except _EntryError as e:
                issues.append(Issue(ERROR, "file_unreadable", None, str(e)))
                continue
            if actual != expected:
                issues.append(Issue(ERROR, "file_mismatch", None, f"{name} does not match its manifest hash"))
            if name.startswith("blobs/"):
                hexpart = name[6:]
                if not _HEX_RE.match(hexpart) or "sha256:" + hexpart != actual:
                    issues.append(Issue(ERROR, "blob_name_mismatch", None, f"{name} is not named by its hash"))
            elif not (name == KEYS or _RUN_PATH_RE.match(name) or _ANCHOR_PATH_RE.match(name)
                      or (sealed_version and (_EXHIBIT_PATH_RE.match(name) or _FINDING_PATH_RE.match(name)))):
                issues.append(Issue(ERROR, "unexpected_file", None, f"{name} is not part of the bundle format"))

        # keys
        bundle_keys: dict[str, dict[str, Any]] = {}
        if KEYS in reader.infos and KEYS in listed:
            try:
                bundle_keys = _load_keys(reader.read(KEYS), issues)
            except _EntryError as e:
                issues.append(Issue(ERROR, "file_unreadable", None, str(e)))
        elif manifest.get("runs"):
            issues.append(Issue(ERROR, "keys_missing", None, "keys.json not found"))

        # 3. exporter signature
        if MANIFEST_SIG in reader.infos:
            try:
                sig_doc = json.loads(reader.read(MANIFEST_SIG))
                kid, sig = sig_doc["key_id"], sig_doc["sig"]
            except (ValueError, KeyError, TypeError, _EntryError):
                issues.append(Issue(ERROR, "bad_manifest_sig", None, "manifest.sig is unreadable"))
            else:
                if exporter_keys is not None:
                    candidates = {k.key_id: k for k in exporter_keys}
                    pk = candidates.get(kid)
                    if pk is None:
                        issues.append(Issue(ERROR, "unknown_exporter_key", None,
                                            f"bundle was signed by {kid!r}, which is not a trusted exporter key"))
                else:
                    entry = bundle_keys.get(kid)
                    pk = entry["_pk"] if entry else None
                    if pk is None:
                        issues.append(Issue(ERROR, "unknown_exporter_key", None, f"no key for exporter {kid!r}"))
                    else:
                        issues.append(Issue(WARNING, "exporter_key_from_bundle", None,
                                            f"exporter signature checked against the bundled key {kid}; compare it with"
                                            " the published Kizari export key"))
                if pk is not None:
                    if pk.verify(SIGNING_CONTEXT + res.bundle_hash.encode(), sig):
                        res.exporter_signed = True
                    else:
                        issues.append(Issue(ERROR, "bad_manifest_sig", None, "exporter signature does not verify"))
        elif require_exporter_signature:
            issues.append(Issue(ERROR, "manifest_unsigned", None, "bundle has no exporter signature"))

        # anchors (F7): read now, checked once the runs are loaded
        anchor_docs: list[tuple[str, Any]] = []
        manifest_anchors = manifest.get("anchors") or []
        if not isinstance(manifest_anchors, list):
            issues.append(Issue(ERROR, "bad_manifest", None, "manifest.anchors must be a list"))
            manifest_anchors = []
        for a in manifest_anchors:
            path = a.get("path") if isinstance(a, dict) else None
            if not isinstance(path, str) or not _ANCHOR_PATH_RE.match(path) or path not in listed:
                issues.append(Issue(ERROR, "bad_anchor", None, f"anchor entry {a!r} has no listed file"))
                continue
            try:
                doc = json.loads(reader.read(path))
            except (ValueError, _EntryError, _TooLarge):
                issues.append(Issue(ERROR, "bad_anchor", None, f"{path} is not readable JSON"))
                continue
            if not isinstance(doc, dict) or not isinstance(doc.get("anchor"), dict) \
                    or doc["anchor"].get("anchor_id") != a.get("anchor_id") \
                    or doc["anchor"].get("merkle_root") != a.get("merkle_root"):
                issues.append(Issue(ERROR, "bad_anchor", None, f"{path} does not match its manifest entry"))
                continue
            anchor_docs.append((path, doc))
        for i, doc in enumerate(extra_anchors):
            anchor_docs.append((f"extra anchor {i + 1}", doc))

        # withheld payloads
        withheld: dict[str, str] = {}
        for w in manifest.get("withheld") or []:
            if isinstance(w, dict) and isinstance(w.get("payload_hash"), str):
                withheld[w["payload_hash"]] = str(w.get("reason", ""))
                res.withheld.append({"payload_hash": w["payload_hash"], "reason": str(w.get("reason", ""))})
            else:
                issues.append(Issue(ERROR, "bad_manifest", None, "withheld entries need a payload_hash"))

        # trust
        if trusted_keys is not None:
            key_map = {k.key_id: k for k in trusted_keys}
            res.keys_source = "supplied"
        else:
            key_map = {kid: e["_pk"] for kid, e in bundle_keys.items()}
            res.keys_source = "bundle"

        # 4 and 5. runs
        runs = manifest.get("runs")
        if not isinstance(runs, list) or not runs:
            return err("no_runs", "manifest lists no runs")
        blob_view = _ZipBlobs(reader)
        run_events: dict[str, list] = {}
        seen_paths: set[str] = set()
        used_bundle_keys = False
        for entry in runs:
            if not isinstance(entry, dict) or not isinstance(entry.get("run_id"), str):
                issues.append(Issue(ERROR, "bad_manifest", None, "run entry without run_id"))
                continue
            run_id = entry["run_id"]
            path = entry.get("path")
            if path != f"runs/{run_id}/events.jsonl" or path in seen_paths:
                issues.append(Issue(ERROR, "bad_run_path", None, f"run {run_id} has path {path!r}"))
                continue
            seen_paths.add(path)
            if path not in reader.infos:
                issues.append(Issue(ERROR, "file_missing", None, f"{path} not in the archive"))
                continue
            try:
                events = [json.loads(line) for line in reader.read(path).splitlines() if line.strip()]
            except (ValueError, _EntryError):
                issues.append(Issue(ERROR, "bad_events_file", None, f"{path} is not JSON lines"))
                continue
            evidence = entry.get("evidence")
            unsigned = evidence == EVIDENCE_UNSIGNED
            r = verify_run(
                events,
                keys=key_map,
                payloads=blob_view,
                require_signatures=not unsigned or require_signed,
                require_complete=False,
                expected_head=entry.get("head_hash") if isinstance(entry.get("head_hash"), str) else "",
                expected_count=entry.get("event_count") if isinstance(entry.get("event_count"), int) else -1,
            )
            # Withheld payloads are declared, not lost: report them as warnings.
            kept = []
            for iss in r.issues:
                if iss.code == "payload_missing" and iss.index is not None:
                    h = events[iss.index].get("payload_hash") if isinstance(events[iss.index], dict) else None
                    if h in withheld:
                        kept.append(Issue(WARNING, "payload_withheld", iss.index, f"withheld: {withheld[h]}"))
                        continue
                kept.append(iss)
            r.issues = kept
            if r.run_id != run_id:
                r.issues.append(Issue(ERROR, "run_id_mismatch", None, f"events belong to {r.run_id!r}, not {run_id!r}"))
            if evidence not in (EVIDENCE_SIGNED, EVIDENCE_UNSIGNED):
                r.issues.append(Issue(ERROR, "bad_evidence_class", None, f"unknown evidence class {evidence!r}"))
            elif evidence == EVIDENCE_SIGNED and not r.signed:
                r.issues.append(Issue(ERROR, "evidence_class_mismatch", None, "manifest says signed, run is not"))
            elif unsigned and r.signed:
                r.issues.append(Issue(ERROR, "evidence_class_mismatch", None, "manifest says unsigned, run is signed"))
            if r.signed:
                if trusted_keys is None:
                    used_bundle_keys = True
                for i, ev in enumerate(events):
                    kinfo = bundle_keys.get(ev.get("key_id")) if isinstance(ev, dict) else None
                    revoked = kinfo.get("revoked_at") if kinfo else None
                    if isinstance(revoked, str) and isinstance(ev.get("ts"), str) and ev["ts"] >= revoked:
                        r.issues.append(Issue(WARNING, "key_revoked", i,
                                              f"signed after key {ev['key_id']} was revoked at {revoked}"))
                        break
            res.runs.append(RunCheck(run_id=run_id, evidence=str(evidence), result=r))
            run_events[run_id] = events
        listed_runs = {n for n in listed if _RUN_PATH_RE.match(n)}
        for extra in sorted(listed_runs - seen_paths):
            issues.append(Issue(ERROR, "unlisted_run", None, f"{extra} is not described in manifest.runs"))
        if used_bundle_keys:
            ids = sorted({k for e in runs if isinstance(e, dict) for k in (e.get("key_ids") or [])})
            issues.append(Issue(WARNING, "keys_from_bundle", None,
                                "signatures checked against keys shipped in the bundle (" + ", ".join(ids)
                                + "); pass --key to check against keys you trust"))
        if not any(r.result.signed for r in res.runs) and require_signed:
            issues.append(Issue(ERROR, "no_signed_runs", None, "bundle has no signed runs"))
        _check_anchors(res, anchor_docs, run_events, tsa_roots)
        if sealed_version:
            _check_sealed(res, manifest, listed, reader, blob_view, run_events, prior, tsa_roots)
    return res


def _check_sealed(res: BundleResult, manifest: Mapping[str, Any], listed: Mapping[str, str], reader: "_Reader",
                  blobs: Mapping[str, bytes], run_events: Mapping[str, list], prior: Any,
                  tsa_roots: Sequence[Any] | None) -> None:
    from .sealed import RunView, verify_sealed

    prior_map: dict[str, Mapping[str, Any]] | None = None
    if prior is not None:
        prior_map = {}
        for i, p in enumerate(prior):
            where = str(p) if isinstance(p, (str, Path)) else f"earlier bundle {i + 1}"
            if hasattr(p, "seek"):
                p.seek(0)
            # An earlier bundle only counts as history once it verifies itself, bytes included.
            check = verify_bundle(p, tsa_roots=tsa_roots)
            if not check.ok:
                res.issues.append(Issue(ERROR, "bad_prior_bundle", None,
                                        f"{where} does not verify ({', '.join(sorted(check.codes()))}); its sealing"
                                        " history is not used"))
                continue
            if hasattr(p, "seek"):
                p.seek(0)
            h, m = read_manifest(p)
            if isinstance(m, dict) and h == check.bundle_hash:
                prior_map[h] = m
    views = {}
    for rc in res.runs:
        if rc.run_id not in run_events:
            continue
        ev = "unverified" if not rc.ok else (EVIDENCE_SIGNED if rc.result.signed else EVIDENCE_UNSIGNED)
        views[rc.run_id] = RunView(run_events[rc.run_id], blobs, ev)

    def add(sev: str, code: str, msg: str) -> None:
        res.issues.append(Issue(ERROR if sev == "error" else WARNING, code, None, msg))

    out = verify_sealed(manifest, listed, reader.read, views, prior_map, add)
    res.exhibits, res.findings = out.exhibits, out.findings


def _check_anchors(res: BundleResult, docs: list[tuple[str, Any]], run_events: Mapping[str, list],
                   roots: Sequence[Any] | None) -> None:
    from .anchor import AnchorError, check_anchor, check_run_anchor, default_roots, read_document

    issues = res.issues
    if not docs:
        issues.append(Issue(WARNING, "not_anchored", None,
                            "no external timestamps: this bundle proves integrity, not when the runs were recorded"))
        return
    if roots is None:
        roots = default_roots()
    by_run = {r.run_id: r for r in res.runs}
    for where, raw in docs:
        try:
            doc = read_document(raw)
        except AnchorError as e:
            issues.append(Issue(ERROR, "bad_anchor", None, f"{where}: {e}"))
            continue
        check = check_anchor(doc["anchor"], roots=roots)
        if check.ok:
            for t in check.tokens:
                if not t.ok:
                    issues.append(Issue(WARNING, "anchor_token_invalid", None,
                                        f"anchor {check.anchor_id}: the {t.tsa or 'unnamed'} timestamp does not"
                                        f" verify ({t.error}); another one does"))
        proved = 0
        for p in doc["proofs"]:
            rid = p.get("run_id") if isinstance(p, dict) else None
            if rid not in by_run:
                continue
            got, error = check_run_anchor(doc, run_events[rid], roots=roots, check=check)
            if error:
                issues.append(Issue(ERROR, "anchor_invalid", None, error))
            else:
                by_run[rid].anchors.append(got)
                proved += 1
        if not proved and check.ok:
            issues.append(Issue(WARNING, "anchor_unused", None, f"anchor {check.anchor_id} covers none of these runs"))
    for r in res.runs:
        if not r.anchors:
            issues.append(Issue(WARNING, "run_not_anchored", None, f"run {r.run_id} has no valid external timestamp"))
            continue
        best = max(r.anchors, key=lambda a: a.through_seq)
        if not best.complete:
            issues.append(Issue(WARNING, "anchor_partial", None,
                                f"run {r.run_id}: events 0 to {best.through_seq} of {best.event_count} are anchored;"
                                " later events rest on the exporter's clock"))
    res.anchored = bool(res.runs) and all(r.anchors for r in res.runs)


def is_bundle(path: str | Path) -> bool:
    p = Path(path)
    return p.is_file() and zipfile.is_zipfile(p)
