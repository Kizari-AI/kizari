"""Tamper tests for the hash chain.

The F4 acceptance rule: an edited, deleted, inserted or reordered event
is detected in 100% of cases. These tests enumerate every single-event
case exhaustively on a 16 event signed run, then use property-based
testing for arbitrary combinations. Each case must fail loudly: the
verifier returns ok=False with at least one error.
"""

from __future__ import annotations

import copy
import itertools
import json

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from kizari_runs import build_run
from kizari import LocalSigner, verify_run
from kizari.canonical import canonical_bytes, sha256_hex
from kizari.events import ENVELOPE_FIELDS, blob_ref, event_hash, signing_bytes

SIGNER = LocalSigner.from_seed(bytes(range(32)))
ATTACKER = LocalSigner.from_seed(bytes(range(1, 33)))
BASE = build_run(SIGNER)
N = len(BASE.events)


def fresh():
    return copy.deepcopy(BASE.events)


def check(events, payloads=None, **kw):
    return verify_run(events, keys=[SIGNER.public_key], payloads=payloads, **kw)


def unchanged(events):
    """True only if the events are byte-for-byte the original run.

    Plain == is not enough: Python treats True == 1 and 1 == 1.0, while the
    canonical bytes (and so hashes and signatures) differ.
    """
    try:
        return [canonical_bytes(e) for e in events] == [canonical_bytes(e) for e in BASE.events]
    except (TypeError, ValueError):
        return False


def assert_detected(events, payloads=None, **kw):
    res = check(events, payloads, **kw)
    assert not res.ok, "tampering was not detected"
    assert res.errors
    return res


def mutate_value(value):
    """Return a different value of a plausible type for a field."""
    if value is None:
        return "01JFEVT0000000000000000000"
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        if value.startswith("sha256:"):
            return value[:-1] + ("0" if value[-1] != "0" else "1")
        if value.startswith("blob://sha256:"):
            return value[:-1] + ("0" if value[-1] != "0" else "1")
        if value.startswith("ed25519:"):
            body = value[len("ed25519:"):]
            flipped = ("A" if body[5] != "A" else "B")
            return "ed25519:" + body[:5] + flipped + body[6:]
        return value + "x"
    raise TypeError(type(value))


def test_baseline_is_clean():
    assert N >= 16
    assert check(fresh(), BASE.blobs).ok


# ---------------------------------------------------------------- edits

EDIT_CASES = [(i, f) for i in range(N) for f in ENVELOPE_FIELDS]


@pytest.mark.parametrize("index,field", EDIT_CASES)
def test_edit_any_field_of_any_event(index, field):
    events = fresh()
    events[index][field] = mutate_value(events[index][field])
    assert_detected(events, BASE.blobs)


@pytest.mark.parametrize("index", range(N))
def test_edit_field_removed(index):
    for field in ENVELOPE_FIELDS:
        events = fresh()
        del events[index][field]
        assert_detected(events)


@pytest.mark.parametrize("index", range(N))
def test_edit_field_added(index):
    events = fresh()
    events[index]["note"] = "added later"
    assert_detected(events)


@pytest.mark.parametrize("index", range(N))
def test_edit_payload_bytes(index):
    """Payload altered in storage, envelope untouched."""
    blobs = dict(BASE.blobs)
    h = BASE.events[index]["payload_hash"]
    payload = json.loads(blobs[h])
    payload["tampered"] = True
    blobs[h] = canonical_bytes(payload)
    res = assert_detected(fresh(), blobs)
    assert "payload_mismatch" in res.codes()


@pytest.mark.parametrize("index", range(N))
def test_edit_payload_and_rehash_envelope(index):
    """Payload altered and payload_hash updated to match: signature must fail."""
    blobs = dict(BASE.blobs)
    events = fresh()
    payload = json.loads(blobs[events[index]["payload_hash"]])
    payload["tampered"] = True
    data = canonical_bytes(payload)
    h = sha256_hex(data)
    blobs[h] = data
    events[index]["payload_hash"] = h
    events[index]["payload_ref"] = blob_ref(h)
    res = assert_detected(events, blobs)
    assert "bad_signature" in res.codes()


@pytest.mark.parametrize("index", range(N))
def test_edit_and_resign_with_attacker_key(index):
    events = fresh()
    events[index]["actor"] = "human:someone-else"
    events[index]["sig"] = ATTACKER.sign(signing_bytes(events[index]))
    res = assert_detected(events)
    assert "bad_signature" in res.codes()


@pytest.mark.parametrize("index", range(N - 1))
def test_edit_and_resign_with_real_key_breaks_next_link(index):
    """Even a key holder cannot edit one event without breaking the chain after it."""
    events = fresh()
    events[index]["actor"] = "human:someone-else"
    events[index]["sig"] = SIGNER.sign(signing_bytes(events[index]))
    res = assert_detected(events)
    assert "chain_broken" in res.codes()


def test_edit_last_event_with_real_key_needs_expected_head():
    """The only key-holder edit the chain alone cannot see: the final event.
    The stored head hash (run.head_hash in the evidence store) and, from F7,
    the external anchor catch it."""
    events = fresh()
    events[-1]["ts"] = "2026-12-14T11:00:00.000Z"
    events[-1]["sig"] = SIGNER.sign(signing_bytes(events[-1]))
    assert check(events).ok
    res = assert_detected(events, expected_head=BASE.head_hash)
    assert "head_mismatch" in res.codes()


# ---------------------------------------------------------------- deletions


@pytest.mark.parametrize("index", range(N))
def test_delete_any_event(index):
    events = fresh()
    del events[index]
    assert_detected(events)


@pytest.mark.parametrize("start,length", [(s, l) for s in range(N) for l in range(2, N - s + 1)])
def test_delete_any_contiguous_range(start, length):
    events = fresh()
    del events[start:start + length]
    assert_detected(events)


@pytest.mark.parametrize("keep", range(1, N))
def test_truncate_tail(keep):
    events = fresh()[:keep]
    res = assert_detected(events)
    assert "missing_run_end" in res.codes()


@pytest.mark.parametrize("keep", range(1, N))
def test_truncate_tail_of_open_run_detected_by_count(keep):
    """For runs that may legitimately be open, the stored count catches truncation."""
    events = fresh()[:keep]
    res = assert_detected(events, require_complete=False, expected_count=N)
    assert "count_mismatch" in res.codes()


def test_empty_run():
    assert_detected([])


# ---------------------------------------------------------------- insertions


def _forged(template_index, signer, **changes):
    ev = copy.deepcopy(BASE.events[template_index])
    ev.update(changes)
    ev["event_id"] = "01JFFORGED0000000000000000"
    if signer is not None:
        ev["key_id"] = signer.key_id
        ev["sig"] = signer.sign(signing_bytes(ev))
    return ev


@pytest.mark.parametrize("pos", range(N + 1))
def test_insert_duplicate_of_existing_event(pos):
    for src in range(N):
        events = fresh()
        events.insert(pos, copy.deepcopy(BASE.events[src]))
        assert_detected(events)


@pytest.mark.parametrize("pos", range(N + 1))
def test_insert_forged_event_attacker_key(pos):
    events = fresh()
    prev = event_hash(events[pos - 1]) if pos else events[0]["prev_hash"]
    events.insert(pos, _forged(2, ATTACKER, seq=pos, prev_hash=prev))
    for j in range(pos + 1, len(events)):
        events[j]["seq"] = j
    assert_detected(events)


@pytest.mark.parametrize("pos", range(N + 1))
def test_insert_forged_event_real_key_without_rewriting_later_events(pos):
    """A key holder who inserts one well-formed event still breaks the link after it."""
    events = fresh()
    prev = event_hash(events[pos - 1]) if pos else events[0]["prev_hash"]
    forged = _forged(2, None, seq=pos, prev_hash=prev, key_id=SIGNER.key_id)
    forged["sig"] = SIGNER.sign(signing_bytes(forged))
    events.insert(pos, forged)
    assert_detected(events)


@pytest.mark.parametrize("pos", range(N + 1))
def test_insert_unsigned_event(pos):
    events = fresh()
    ev = _forged(2, None, key_id=None, sig=None)
    events.insert(pos, ev)
    res = assert_detected(events)
    assert "unsigned_events" in res.codes()


@pytest.mark.parametrize("index", range(N))
def test_splice_event_from_another_run(index):
    """Replace an event with the same-position event of another run signed by the same key."""
    other = build_run(SIGNER, run_id="01JFRUN0000000000000000002")
    events = fresh()
    events[index] = copy.deepcopy(other.events[index])
    assert_detected(events)


def test_splice_whole_run_under_wrong_id():
    other = build_run(SIGNER, run_id="01JFRUN0000000000000000002")
    events = fresh()
    events[5:] = copy.deepcopy(other.events[5:])
    assert_detected(events)


# ---------------------------------------------------------------- reordering


@pytest.mark.parametrize("a,b", list(itertools.combinations(range(N), 2)))
def test_swap_any_two_events(a, b):
    events = fresh()
    events[a], events[b] = events[b], events[a]
    assert_detected(events)


@pytest.mark.parametrize("a,b", list(itertools.combinations(range(N), 2)))
def test_swap_and_renumber_seq(a, b):
    """Swap two events and fix seq on both: signatures and links still fail."""
    events = fresh()
    events[a], events[b] = events[b], events[a]
    events[a]["seq"], events[b]["seq"] = a, b
    assert_detected(events)


@pytest.mark.parametrize("src,dst", [(s, d) for s in range(N) for d in range(N) if s != d])
def test_move_one_event(src, dst):
    events = fresh()
    ev = events.pop(src)
    events.insert(dst, ev)
    assert_detected(events)


def test_reverse_whole_run():
    assert_detected(list(reversed(fresh())))


# ---------------------------------------------------------------- unsigned chains (imports)

UNSIGNED = build_run(None)


@pytest.mark.parametrize("index", range(len(UNSIGNED.events) - 1))
def test_unsigned_chain_still_detects_edits_before_head(index):
    events = copy.deepcopy(UNSIGNED.events)
    events[index]["actor"] = "someone-else"
    res = verify_run(events, require_signatures=False)
    assert not res.ok and "chain_broken" in res.codes()


@pytest.mark.parametrize("index", range(len(UNSIGNED.events)))
def test_unsigned_chain_reorder_detected(index):
    events = copy.deepcopy(UNSIGNED.events)
    j = (index + 1) % len(events)
    events[index], events[j] = events[j], events[index]
    assert not verify_run(events, require_signatures=False).ok


# ---------------------------------------------------------------- random combinations

op = st.one_of(
    st.tuples(st.just("edit"), st.integers(0, N - 1), st.sampled_from(ENVELOPE_FIELDS)),
    st.tuples(st.just("delete"), st.integers(0, N - 1), st.just(None)),
    st.tuples(st.just("duplicate"), st.integers(0, N - 1), st.integers(0, N)),
    st.tuples(st.just("swap"), st.integers(0, N - 1), st.integers(0, N - 1)),
    st.tuples(st.just("renumber"), st.just(0), st.just(None)),
)


@settings(max_examples=3000, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(st.lists(op, min_size=1, max_size=6))
def test_random_tampering_is_always_detected(ops):
    events = fresh()
    for kind, a, b in ops:
        if not events:
            break
        a = min(a, len(events) - 1)
        if kind == "edit":
            events[a][b] = mutate_value(events[a][b])
        elif kind == "delete":
            del events[a]
        elif kind == "duplicate":
            events.insert(min(b, len(events)), copy.deepcopy(events[a]))
        elif kind == "swap":
            b = min(b, len(events) - 1)
            events[a], events[b] = events[b], events[a]
        elif kind == "renumber":
            for j, ev in enumerate(events):
                ev["seq"] = j
    res = check(events, BASE.blobs)
    if unchanged(events):
        assert res.ok
    else:
        assert not res.ok, f"undetected after {ops}"


@settings(max_examples=300, deadline=None)
@given(st.permutations(list(range(N))))
def test_any_permutation_is_detected(perm):
    events = [copy.deepcopy(BASE.events[i]) for i in perm]
    res = check(events)
    if list(perm) == list(range(N)):
        assert res.ok
    else:
        assert not res.ok


json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=8),
    lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=4), c, max_size=3),
    max_leaves=6,
)


@settings(max_examples=1000, deadline=None)
@given(st.integers(0, N - 1), st.sampled_from(ENVELOPE_FIELDS + ("extra",)), json_values)
def test_garbage_values_never_crash_and_are_detected(index, field, value):
    events = fresh()
    events[index][field] = value
    res = check(events)
    if unchanged(events):
        assert res.ok
    else:
        assert not res.ok


@settings(max_examples=200, deadline=None)
@given(st.integers(0, N - 1), json_values)
def test_non_object_event_is_detected(index, value):
    events = fresh()
    events[index] = value
    assert not check(events).ok


@pytest.mark.parametrize("value", [True, False, 1.0, 0.0])
def test_bool_or_float_in_place_of_int_seq_is_detected(value):
    """Found by CI: seq=True equals 1 in Python but is a different event on the wire."""
    events = fresh()
    idx = int(value) if int(value) < N else 0
    events[idx]["seq"] = value
    assert not unchanged(events)
    assert_detected(events)
