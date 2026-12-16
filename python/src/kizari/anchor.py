"""External anchoring (F7): prove that a record existed at a point in time.

Every run's hash chain ends in a head hash that commits to every earlier
event. An anchor collects the current head of each run into a Merkle tree
(RFC 9162 hashing, so a leaf can never pass for an inner node) and has the
root timestamped by public RFC 3161 time-stamping authorities. A short
inclusion proof then ties one run to that root.

Anyone can check an anchor offline: the timestamp token is signed by the
authority, whose certificate chains to a public root pinned in this
package. Nothing on the Kizari side is trusted, so the proof holds even
against Kizari: events changed after the anchor time no longer match the
anchored head.

Anchor file (format ``kizari-anchor/0.1``)::

    {"format": "kizari-anchor/0.1",
     "anchor": {"anchor_id", "merkle_root", "tree_size", "created_at",
                "timestamps": [{"tsa", "url", "gen_time", "token"}]},
     "proofs": [{"run_id", "seq", "head", "leaf_index", "path": [hex, ...]}]}

``token`` is the base64 DER TimeStampResp. The authority signs
sha256(``kizari-anchor/0.1\\n`` + merkle root).
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import secrets
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from .canonical import canonical_bytes

FORMAT = "kizari-anchor/0.1"
CONTEXT = b"kizari-anchor/0.1\n"


class AnchorError(Exception):
    """An anchor could not be made or does not verify."""


# ---------------------------------------------------------------------------- Merkle tree (RFC 9162)

def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_bytes(run_id: str, seq: int, head: str) -> bytes:
    return canonical_bytes({"run_id": run_id, "seq": seq, "head": head})


def leaf_hash(run_id: str, seq: int, head: str) -> bytes:
    return _h(b"\x00" + leaf_bytes(run_id, seq, head))


def _node(left: bytes, right: bytes) -> bytes:
    return _h(b"\x01" + left + right)


def _split(n: int) -> int:
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Merkle tree hash of leaf hashes (RFC 9162, section 2.1.1)."""
    n = len(leaves)
    if n == 0:
        return _h(b"")
    if n == 1:
        return leaves[0]
    k = _split(n)
    return _node(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def inclusion_path(index: int, leaves: Sequence[bytes]) -> list[bytes]:
    """Audit path for leaf ``index`` (RFC 9162, section 2.1.3.1)."""
    n = len(leaves)
    if not 0 <= index < n:
        raise ValueError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_path(index, leaves[:k]) + [merkle_root(leaves[k:])]
    return inclusion_path(index - k, leaves[k:]) + [merkle_root(leaves[:k])]


def root_from_path(leaf: bytes, index: int, size: int, path: Sequence[bytes]) -> bytes | None:
    """Recompute the root from a leaf and its audit path (RFC 9162, section 2.1.3.2)."""
    if not 0 <= index < size:
        return None
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def message_for(merkle_root_hex: str) -> bytes:
    """The bytes the timestamp authority's imprint covers (as sha256)."""
    return CONTEXT + merkle_root_hex.encode()


# ---------------------------------------------------------------------------- authorities and roots

@dataclass(frozen=True)
class TSA:
    name: str
    url: str


DEFAULT_TSAS: tuple[TSA, ...] = (
    TSA("digicert", "http://timestamp.digicert.com"),
    TSA("sectigo", "https://timestamp.sectigo.com"),
)

Transport = Callable[[str, bytes, float], bytes]


def http_transport(url: str, body: bytes, timeout: float) -> bytes:
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/timestamp-query",
                                          "Accept": "application/timestamp-reply",
                                          "User-Agent": "kizari-anchor"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def default_roots() -> list[Any]:
    """Public roots for the default authorities, pinned in this package."""
    from cryptography import x509

    out = []
    folder = resources.files("kizari").joinpath("tsa_roots")
    for item in sorted(folder.iterdir(), key=lambda p: p.name):
        if item.name.endswith(".pem"):
            out.extend(x509.load_pem_x509_certificates(item.read_bytes()))
    return out


def load_roots(paths: Iterable[str]) -> list[Any]:
    from cryptography import x509

    out = []
    for p in paths:
        with open(p, "rb") as f:
            out.extend(x509.load_pem_x509_certificates(f.read()))
    return out


# ---------------------------------------------------------------------------- timestamps

def _utc(t: dt.datetime) -> str:
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.timezone.utc)
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class TokenCheck:
    tsa: str
    ok: bool
    gen_time: str | None = None
    error: str | None = None
    signer: str | None = None
    #: sha256 of the certificate that signed the token, hex. ``tsa`` is only the label the
    #: anchor file gives the token; this is who the check found to have signed it.
    signer_fingerprint: str | None = None


def _tlv_at(data: bytes, i: int) -> tuple[int, int, int]:
    """(tag, start of value, end of value) for the DER element at ``i``."""
    if i + 2 > len(data):
        raise ValueError("truncated")
    n = data[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4:
            raise ValueError("unsupported length")
        n = int.from_bytes(data[j:j + k], "big")
        j += k
    if j + n > len(data):
        raise ValueError("truncated")
    return data[i], j, j + n


def _items(data: bytes, start: int, end: int) -> list[tuple[int, int, int, int]]:
    out, i = [], start
    while i < end:
        t, s, e = _tlv_at(data, i)
        out.append((t, i, s, e))
        i = e
    return out


def _enc(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(b)]) + b + body


def normalize_token(der: bytes) -> bytes:
    """Sort the certificate bag of a timestamp response into DER order.

    Several public authorities (DigiCert and Sectigo among them) send the
    certificates in SignedData in the order they chain, which is valid BER
    but not DER, and strict parsers refuse it. The bag is not covered by the
    signature, so sorting it changes nothing that is checked. Anything else
    is returned unchanged.
    """
    try:
        _, s, e = _tlv_at(der, 0)                      # TimeStampResp
        resp = _items(der, s, e)
        if len(resp) < 2:
            return der
        _, ci_off, ci_s, ci_e = resp[1]                 # ContentInfo
        ci = _items(der, ci_s, ci_e)
        _, _, x_s, x_e = ci[1]                          # [0] EXPLICIT
        _, sd_off, sd_s, sd_e = _items(der, x_s, x_e)[0]  # SignedData
        sd = _items(der, sd_s, sd_e)
        parts = []
        changed = False
        for t, off, vs, ve in sd:
            if t == 0xA0:                               # certificates [0] IMPLICIT SET OF
                certs = [der[o:ce] for _, o, _, ce in _items(der, vs, ve)]
                if certs != sorted(certs):
                    changed = True
                    parts.append(_enc(0xA0, b"".join(sorted(certs))))
                    continue
            parts.append(der[off:ve])
        if not changed:
            return der
        signed_data = _enc(der[sd_off], b"".join(parts))
        explicit = _enc(der[ci[1][1]], signed_data)
        content_info = _enc(der[ci_off], der[ci[0][1]:ci[0][3]] + explicit + der[ci[1][3]:ci_e])
        return _enc(der[0], der[resp[0][1]:resp[0][3]] + content_info + der[resp[1][3]:e])
    except (ValueError, IndexError):
        return der


def check_token(token_der: bytes, message: bytes, roots: Sequence[Any], *, nonce: int | None = None,
                tsa: str = "") -> TokenCheck:
    """Verify one RFC 3161 response over ``message`` against ``roots``. Never raises."""
    try:
        from rfc3161_client import VerifierBuilder, decode_timestamp_response
        from rfc3161_client.errors import VerificationError
    except ImportError:  # pragma: no cover - a dependency of this package
        return TokenCheck(tsa, False, error="rfc3161-client is not installed")
    try:
        resp = decode_timestamp_response(normalize_token(token_der))
    except Exception as e:  # noqa: BLE001 - any parse failure is a bad token
        return TokenCheck(tsa, False, error=f"unreadable timestamp token: {e}")
    if not roots:
        return TokenCheck(tsa, False, error="no trusted timestamp roots")
    builder = VerifierBuilder()
    for r in roots:
        builder = builder.add_root_certificate(r)
    if nonce is not None:
        builder = builder.nonce(nonce)
    try:
        builder.build().verify_message(resp, message)
    except (VerificationError, ValueError) as e:
        return TokenCheck(tsa, False, error=(str(e) or type(e).__name__).split(": ErrorStack")[0])
    except Exception as e:  # noqa: BLE001 - malformed structures surface as other errors
        return TokenCheck(tsa, False, error=f"{type(e).__name__}: {e}")
    signer = fingerprint = None
    try:
        from cryptography import x509

        si = next(iter(resp.signed_data.signer_infos))
        for der in resp.signed_data.certificates:
            c = x509.load_der_x509_certificate(der)
            if c.issuer == si.issuer and c.serial_number == si.serial_number:
                signer = c.subject.rfc4514_string()
                fingerprint = hashlib.sha256(bytes(der)).hexdigest()
    except Exception:  # noqa: BLE001 - the name is for display only
        signer = fingerprint = None
    return TokenCheck(tsa, True, gen_time=_utc(resp.tst_info.gen_time), signer=signer, signer_fingerprint=fingerprint)


def request_timestamp(message: bytes, tsa: TSA, *, transport: Transport | None = None,
                      roots: Sequence[Any] | None = None, timeout: float = 20.0) -> dict:
    """Ask ``tsa`` to timestamp ``message`` and check the answer before keeping it."""
    from rfc3161_client import HashAlgorithm, TimestampRequestBuilder

    req = (TimestampRequestBuilder().data(message).hash_algorithm(HashAlgorithm.SHA256).nonce(nonce=True)
           .cert_request(cert_request=True).build())
    try:
        raw = (transport or http_transport)(tsa.url, req.as_bytes(), timeout)
    except Exception as e:
        raise AnchorError(f"{tsa.name}: request failed: {type(e).__name__}: {e}") from e
    check = check_token(raw, message, roots if roots is not None else default_roots(), nonce=req.nonce, tsa=tsa.name)
    if not check.ok:
        raise AnchorError(f"{tsa.name}: timestamp does not verify: {check.error}")
    return {"tsa": tsa.name, "url": tsa.url, "gen_time": check.gen_time, "signer": check.signer,
            "token": base64.b64encode(raw).decode()}


# ---------------------------------------------------------------------------- anchors

#: The kind of leaf every anchor had before other things than runs were anchored.
RUN = "run"


def subject_leaf_hash(kind: str, subject: str, seq: int, head: str) -> bytes:
    """The leaf hash of something that is not a run (a policy version, for one).

    It names its kind, so it can never equal the leaf of a run, whatever the run is called.
    """
    return _h(b"\x00" + canonical_bytes({"kind": kind, "subject": subject, "seq": seq, "head": head}))


@dataclass(frozen=True)
class Leaf:
    """One leaf of an anchor's tree. For a run: its id, the sequence number of its latest event
    and that event's hash. For another ``kind``, ``run_id`` holds the subject's name."""

    run_id: str
    seq: int
    head: str
    kind: str = RUN

    def hash(self) -> bytes:
        if self.kind == RUN:
            return leaf_hash(self.run_id, self.seq, self.head)
        return subject_leaf_hash(self.kind, self.run_id, self.seq, self.head)


@dataclass
class Anchor:
    record: dict
    leaves: list[Leaf]
    errors: list[str] = field(default_factory=list)

    @property
    def anchor_id(self) -> str:
        return self.record["anchor_id"]

    def proof(self, run_id: str) -> dict:
        idx = next((i for i, lf in enumerate(self.leaves) if lf.kind == RUN and lf.run_id == run_id), None)
        if idx is None:
            raise KeyError(run_id)
        return proof_for(self.leaves, idx)

    def document(self, run_ids: Iterable[str] | None = None) -> dict:
        """The anchor file for some or all of its runs."""
        ids = [lf.run_id for lf in self.leaves if lf.kind == RUN] if run_ids is None else list(run_ids)
        return {"format": FORMAT, "anchor": self.record, "proofs": [self.proof(r) for r in ids]}


def proof_for(leaves: Sequence[Leaf], index: int) -> dict:
    hashes = [lf.hash() for lf in leaves]
    lf = leaves[index]
    path = [p.hex() for p in inclusion_path(index, hashes)]
    if lf.kind == RUN:
        return {"run_id": lf.run_id, "seq": lf.seq, "head": lf.head, "leaf_index": index, "path": path}
    # No "run_id" key: nothing that looks for a run's proof can take this one for it.
    return {"kind": lf.kind, "subject": lf.run_id, "seq": lf.seq, "head": lf.head, "leaf_index": index, "path": path}


def create_anchor(leaves: Sequence[Leaf], *, tsas: Sequence[TSA] = DEFAULT_TSAS, transport: Transport | None = None,
                  roots: Sequence[Any] | None = None, now: dt.datetime | None = None,
                  min_timestamps: int = 1, timeout: float = 20.0) -> Anchor:
    """Build the tree over ``leaves`` and timestamp its root with every authority.

    Succeeds when at least ``min_timestamps`` authorities answered with a
    token that verifies; the failures are kept in ``Anchor.errors``.
    """
    if not leaves:
        raise AnchorError("nothing to anchor")
    if len({(lf.kind, lf.run_id) for lf in leaves}) != len(leaves):
        raise AnchorError("one leaf per run")
    # Runs first, in the order they always had; then the other kinds.
    leaves = sorted(leaves, key=lambda lf: (lf.kind != RUN, lf.kind, lf.run_id))
    root = merkle_root([lf.hash() for lf in leaves]).hex()
    message = message_for(root)
    stamps, errors = [], []
    for tsa in tsas:
        try:
            stamps.append(request_timestamp(message, tsa, transport=transport, roots=roots, timeout=timeout))
        except AnchorError as e:
            errors.append(str(e))
    if len(stamps) < min_timestamps:
        raise AnchorError("no timestamp authority gave a valid token: " + "; ".join(errors))
    created = _utc(now or dt.datetime.now(dt.timezone.utc))
    record = {
        "anchor_id": "anc_" + created.replace("-", "").replace(":", "").rstrip("Z") + "_" + root[:12]
                     + "_" + secrets.token_hex(2),
        "merkle_root": root,
        "tree_size": len(leaves),
        "created_at": created,
        "timestamps": stamps,
    }
    return Anchor(record, list(leaves), errors)


# ---------------------------------------------------------------------------- checking

@dataclass
class AnchorCheck:
    anchor_id: str
    ok: bool
    merkle_root: str = ""
    tokens: list[TokenCheck] = field(default_factory=list)
    error: str | None = None

    @property
    def time(self) -> str | None:
        """The earliest verified timestamp: the record existed by then."""
        times = sorted(t.gen_time for t in self.tokens if t.ok and t.gen_time)
        return times[0] if times else None

    @property
    def authorities(self) -> list[str]:
        return [t.tsa for t in self.tokens if t.ok]


def check_anchor(record: Mapping[str, Any], *, roots: Sequence[Any] | None = None) -> AnchorCheck:
    """Check every timestamp in an anchor record. ok when at least one verifies."""
    aid = str(record.get("anchor_id", ""))
    root = record.get("merkle_root")
    if not isinstance(root, str) or len(root) != 64:
        return AnchorCheck(aid, False, error="anchor has no merkle_root")
    stamps = record.get("timestamps")
    if not isinstance(stamps, list) or not stamps:
        return AnchorCheck(aid, False, root, error="anchor has no timestamps")
    roots = list(roots) if roots is not None else default_roots()
    message = message_for(root)
    checks = []
    for s in stamps:
        name = str((s or {}).get("tsa", "")) if isinstance(s, dict) else ""
        try:
            der = base64.b64decode((s or {}).get("token", ""), validate=True)
        except (ValueError, TypeError, AttributeError):
            checks.append(TokenCheck(name, False, error="token is not base64"))
            continue
        c = check_token(der, message, roots, tsa=name)
        if c.ok and isinstance(s, dict) and s.get("gen_time") not in (None, c.gen_time):
            c = TokenCheck(name, False, error="recorded gen_time differs from the token")
        checks.append(c)
    ok = any(c.ok for c in checks)
    return AnchorCheck(aid, ok, root, checks, None if ok else "no timestamp in the anchor verifies")


def check_proof(proof: Mapping[str, Any], record: Mapping[str, Any]) -> bool:
    """Does ``proof`` place its run head (or, with a ``kind``, its subject) in the anchor's tree?"""
    try:
        if "kind" in proof:
            if proof["kind"] == RUN or "run_id" in proof:
                return False
            leaf = subject_leaf_hash(str(proof["kind"]), str(proof["subject"]), int(proof["seq"]), str(proof["head"]))
        else:
            leaf = leaf_hash(str(proof["run_id"]), int(proof["seq"]), str(proof["head"]))
        path = [bytes.fromhex(p) for p in proof["path"]]
        got = root_from_path(leaf, int(proof["leaf_index"]), int(record["tree_size"]), path)
        return got is not None and got.hex() == record["merkle_root"]
    except (KeyError, TypeError, ValueError):
        return False


def read_document(data: bytes | str | Mapping[str, Any]) -> dict:
    import json

    doc = dict(data) if isinstance(data, Mapping) else json.loads(data)
    if doc.get("format") != FORMAT:
        raise AnchorError(f"not a {FORMAT} file")
    if not isinstance(doc.get("anchor"), dict) or not isinstance(doc.get("proofs"), list):
        raise AnchorError("anchor file needs anchor and proofs")
    return doc


@dataclass
class RunAnchor:
    """What one verified anchor proves about one run."""

    anchor_id: str
    time: str
    authorities: list[str]
    through_seq: int
    event_count: int

    @property
    def complete(self) -> bool:
        return self.through_seq == self.event_count - 1

    def as_dict(self) -> dict:
        return {"anchor_id": self.anchor_id, "time": self.time, "authorities": self.authorities,
                "through_seq": self.through_seq, "event_count": self.event_count, "complete": self.complete}


def check_run_anchor(doc: Mapping[str, Any], events: Sequence[Mapping[str, Any]], *,
                     roots: Sequence[Any] | None = None, check: AnchorCheck | None = None) -> tuple[RunAnchor | None, str | None]:
    """Check an anchor file against a run's events. Returns (result, error)."""
    from .events import event_hash

    if not events:
        return None, "run has no events"
    run_id = events[0].get("run_id")
    record = doc["anchor"]
    proof = next((p for p in doc.get("proofs") or [] if isinstance(p, dict) and p.get("run_id") == run_id), None)
    if proof is None:
        return None, f"anchor {record.get('anchor_id')} has no proof for run {run_id}"
    check = check or check_anchor(record, roots=roots)
    if not check.ok:
        bad = "; ".join(f"{t.tsa}: {t.error}" for t in check.tokens if not t.ok) or check.error
        return None, f"anchor {check.anchor_id} does not verify: {bad}"
    if not check_proof(proof, record):
        return None, f"run {run_id} is not in anchor {check.anchor_id}'s Merkle tree"
    seq = proof.get("seq")
    ev = next((e for e in events if e.get("seq") == seq), None)
    if ev is None:
        return None, f"anchor {check.anchor_id} covers event {seq}, which is not in the run"
    if event_hash(ev) != proof.get("head"):
        return None, f"event {seq} of run {run_id} changed after anchor {check.anchor_id}"
    return RunAnchor(check.anchor_id, check.time or "", check.authorities, int(seq), len(events)), None
