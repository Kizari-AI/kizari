"""A company's own list of end customers, read from a CSV file, for ``kizari customers sync``.

The list adds what the company says about its clients (a name, its own reference, a segment
and a few attributes) to the end customers its runs are labelled with. It is read here, on the
company's machine. With a salt (``--hash`` and ``KIZARI_CUSTOMER_SALT``) every id and account is
replaced by the same ``h1:`` key the recorder writes, so a name can be attached to a hashed end
customer and the raw id is never sent.

Columns, in any order (only ``id`` is required):

    id, account, kind, name, external_ref, segment, attr:<name> ...

An empty cell leaves that field as it is. ``attr:plan`` becomes the attribute ``plan``.
"""

from __future__ import annotations

import csv
import io

from .customers import KINDS, CustomerError, _check_id, customer_key

COLUMNS = ("id", "account", "kind", "name", "external_ref", "segment")
ATTR_PREFIX = "attr:"
MAX_ROWS = 100_000
MAX_ATTRS = 20


def read_customer_csv(text: str, salt: bytes | None = None) -> list[dict]:
    """The rows of a CSV file as sync rows. Raises CustomerError naming the first bad line."""
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    if not reader.fieldnames:
        raise CustomerError("the file is empty; its first line names the columns, starting with id")
    names = [n.strip() for n in reader.fieldnames]
    if "id" not in names:
        raise CustomerError("the first line must name an id column")
    unknown = [n for n in names if n and n not in COLUMNS and not n.startswith(ATTR_PREFIX)]
    if unknown:
        raise CustomerError(f"unknown column {unknown[0]!r}; the columns are {', '.join(COLUMNS)} and attr:<name>")
    attrs = [n for n in names if n.startswith(ATTR_PREFIX)]
    if len(attrs) > MAX_ATTRS:
        raise CustomerError(f"at most {MAX_ATTRS} attr: columns")
    if any(not n[len(ATTR_PREFIX):] for n in attrs):
        raise CustomerError("an attr: column needs a name after attr:")
    rows: list[dict] = []
    for line, raw in enumerate(reader, start=2):
        cells = {(k or "").strip(): (v or "").strip() for k, v in raw.items() if k is not None}
        if None in raw:
            raise CustomerError(f"line {line}: more cells than columns")
        if not any(cells.values()):
            continue
        try:
            raw_id = _check_id(cells.get("id"), "id")
            row: dict = {"id": customer_key(raw_id, salt) if salt else raw_id}
            if cells.get("account"):
                acct = _check_id(cells["account"], "account")
                row["account"] = customer_key(acct, salt) if salt else acct
            if cells.get("kind"):
                if cells["kind"] not in KINDS:
                    raise CustomerError("kind is organisation or person")
                row["kind"] = cells["kind"]
        except CustomerError as e:
            raise CustomerError(f"line {line}: {e}") from None
        if salt:
            row["hashed"] = True
        for field in ("name", "external_ref", "segment"):
            if cells.get(field):
                row[field] = cells[field]
        found = {n[len(ATTR_PREFIX):]: cells[n] for n in attrs if cells.get(n)}
        if found:
            row["attributes"] = found
        rows.append(row)
        if len(rows) > MAX_ROWS:
            raise CustomerError(f"more than {MAX_ROWS} rows; split the file")
    if not rows:
        raise CustomerError("the file has no rows")
    return rows
