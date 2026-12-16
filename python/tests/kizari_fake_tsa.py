"""A stand-in RFC 3161 timestamp authority, for tests only.

It issues real, standard tokens (CMS SignedData over a TSTInfo, with the
signing-certificate attribute) under its own throwaway root, so the code
that checks anchors runs exactly as it does against DigiCert or Sectigo.
Nothing here ships in the package: production anchors come from public
authorities and are checked against the roots pinned in ``tsa_roots/``.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# ---------------------------------------------------------------------------- minimal DER


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(sorted(items)))


def _int(v: int) -> bytes:
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    return _tlv(0x02, b)


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, body)


def _octets(b: bytes) -> bytes:
    return _tlv(0x04, b)


def _explicit(n: int, body: bytes) -> bytes:
    return _tlv(0xA0 + n, body)


def _gentime(t: dt.datetime) -> bytes:
    return _tlv(0x18, t.astimezone(dt.timezone.utc).strftime("%Y%m%d%H%M%SZ").encode())


def _read(data: bytes, i: int) -> tuple[int, int, int]:
    """(tag, start of value, end of value) of the TLV at ``i``."""
    tag = data[i]
    n = data[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(data[j:j + k], "big")
        j += k
    return tag, j, j + n


def _children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out, i = [], start
    while i < end:
        t, s, e = _read(data, i)
        out.append((t, s, e))
        i = e
    return out


SHA256 = "2.16.840.1.101.3.4.2.1"
SIGNED_DATA = "1.2.840.113549.1.7.2"
TST_INFO = "1.2.840.113549.1.9.16.1.4"
CONTENT_TYPE = "1.2.840.113549.1.9.3"
MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
RSA_SHA256 = "1.2.840.113549.1.1.11"
POLICY = "1.3.6.1.4.1.99999.1"  # private test arc


def _alg(oid: str) -> bytes:
    return _seq(_oid(oid))


# ---------------------------------------------------------------------------- the authority


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Kizari test"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


class FakeTSA:
    """Root, intermediate and a time-stamping leaf, and a ``transport`` that answers requests.

    ``clock`` sets genTime; ``tamper`` corrupts answers to test the checks.
    """

    def __init__(self, name: str = "Kizari Test TSA", *, clock: dt.datetime | None = None, algorithm: str = "ec"):
        start = dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc)
        end = dt.datetime(2120, 1, 1, tzinfo=dt.timezone.utc)
        self.algorithm = algorithm  # "rsa" signs like the public authorities do (PKCS #1 v1.5, SHA-256)

        def new_key():
            if algorithm == "rsa":
                return rsa.generate_private_key(public_exponent=65537, key_size=2048)
            return ec.generate_private_key(ec.SECP256R1())

        self.root_key, self.ca_key, self.key = new_key(), new_key(), new_key()

        def cert(subject, issuer, pub, signer, *, ca: bool, eku: bool = False):
            b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
                 .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
                 .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
                 .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False))
            if ca:
                b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                                    critical=True)
            else:
                b = b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                                    critical=True)
            if eku:
                b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            return b.sign(signer, hashes.SHA256())

        self.root = cert(_name(name + " Root"), _name(name + " Root"), self.root_key.public_key(), self.root_key,
                         ca=True)
        self.ca = cert(_name(name + " CA"), self.root.subject, self.ca_key.public_key(), self.root_key, ca=True)
        self.cert = cert(_name(name), self.ca.subject, self.key.public_key(), self.ca_key, ca=False, eku=True)
        self.clock = clock
        self.serial = 1
        self.tamper: str | None = None  # "imprint", "signature", "status"
        self.chain_order = False  # send certificates leaf first, as DigiCert and Sectigo do (BER, not DER)
        self.requests = 0

    @property
    def root_pem(self) -> bytes:
        return self.root.public_bytes(serialization.Encoding.PEM)

    def transport(self, url: str, body: bytes, timeout: float) -> bytes:
        self.requests += 1
        return self.respond(body)

    def respond(self, request_der: bytes) -> bytes:
        imprint, nonce = self._parse_request(request_der)
        if self.tamper == "status":
            return _seq(_seq(_int(2)))  # rejection
        if self.tamper == "imprint":
            imprint = hashlib.sha256(b"something else").digest()
        return self.token(imprint, nonce)

    @staticmethod
    def _parse_request(der: bytes) -> tuple[bytes, int | None]:
        _, s, e = _read(der, 0)
        kids = _children(der, s, e)
        mi = kids[1]
        mi_kids = _children(der, mi[1], mi[2])
        imprint = der[mi_kids[1][1]:mi_kids[1][2]]
        nonce = None
        for t, cs, ce in kids[2:]:
            if t == 0x02:
                nonce = int.from_bytes(der[cs:ce], "big", signed=True)
        return imprint, nonce

    def _cert_order(self, leaf: bytes, ca: bytes) -> list[bytes]:
        if self.chain_order:
            return [leaf, ca] if [leaf, ca] != sorted([leaf, ca]) else [ca, leaf]  # always out of DER order
        return sorted([leaf, ca])

    def token(self, imprint: bytes, nonce: int | None) -> bytes:
        now = self.clock or dt.datetime.now(dt.timezone.utc)
        self.serial += 1
        tst = _seq(_int(1), _oid(POLICY), _seq(_alg(SHA256), _octets(imprint)), _int(self.serial), _gentime(now),
                   *([_int(nonce)] if nonce is not None else []))
        cert_der = self.cert.public_bytes(serialization.Encoding.DER)
        ca_der = self.ca.public_bytes(serialization.Encoding.DER)
        ess = _seq(_seq(_seq(_octets(hashlib.sha256(cert_der).digest()))))
        attrs = [
            _seq(_oid(CONTENT_TYPE), _set(_oid(TST_INFO))),
            _seq(_oid(MESSAGE_DIGEST), _set(_octets(hashlib.sha256(tst).digest()))),
            _seq(_oid(SIGNING_CERT_V2), _set(ess)),
        ]
        signed_attrs = _set(*attrs)
        how = (padding.PKCS1v15(), hashes.SHA256()) if self.algorithm == "rsa" else (ec.ECDSA(hashes.SHA256()),)
        sig = (self.root_key if self.tamper == "signature" else self.key).sign(signed_attrs, *how)
        issuer_der = self.cert.issuer.public_bytes()
        signer_info = _seq(
            _int(1), _seq(issuer_der, _int(self.cert.serial_number)), _alg(SHA256),
            b"\xa0" + signed_attrs[1:],  # [0] IMPLICIT SET OF Attribute
            _alg(RSA_SHA256 if self.algorithm == "rsa" else ECDSA_SHA256), _octets(sig))
        signed_data = _seq(
            _int(3), _set(_alg(SHA256)), _seq(_oid(TST_INFO), _explicit(0, _octets(tst))),
            _tlv(0xA0, b"".join(self._cert_order(cert_der, ca_der))), _set(signer_info))
        content_info = _seq(_oid(SIGNED_DATA), _explicit(0, signed_data))
        return _seq(_seq(_int(0)), content_info)


def fake_tsa(**kw: Any) -> FakeTSA:
    return FakeTSA(**kw)
