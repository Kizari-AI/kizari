"""``kizari`` command line tool: verify, bundle, anchor, import, keyd and keygen."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .customers import SALT_ENV, CustomerError, customer_key, salt_bytes
from .crypto import LocalSigner, PublicKey
from .store import DirBlobs, read_events
from .verify import verify_run


def _print_issue(prefix: str, issue) -> None:
    print(f"{prefix}{issue}")


def _anchor_files(paths) -> list[dict]:
    out = []
    for p in paths or []:
        out.append(json.loads(Path(p).read_text()))
    return out


def _run_dir_anchors(run_dir: Path) -> list[dict]:
    d = run_dir / "anchors"
    return [json.loads(f.read_text()) for f in sorted(d.glob("*.json"))] if d.is_dir() else []


def _tsa_roots(args: argparse.Namespace):
    if not getattr(args, "tsa_roots", None):
        return None
    from .anchor import load_roots

    return load_roots(args.tsa_roots)


def _anchor_line(anchors) -> str:
    if not anchors:
        return "not anchored"
    best = min(anchors, key=lambda a: a.time)
    span = "all events" if best.complete else f"events 0 to {best.through_seq} of {best.event_count}"
    return f"anchored at {best.time} by {', '.join(best.authorities)} ({span})"


def _verify_bundle(args: argparse.Namespace) -> int:
    from .bundle import verify_bundle

    trusted = [PublicKey.from_text(k) for k in args.key] if args.key else None
    exporter = [PublicKey.from_text(k) for k in args.exporter_key] if args.exporter_key else None
    res = verify_bundle(args.run, trusted_keys=trusted, exporter_keys=exporter,
                        require_signed=args.require_signed,
                        require_exporter_signature=args.require_exporter_signature,
                        extra_anchors=_anchor_files(args.anchor), tsa_roots=_tsa_roots(args),
                        prior=args.prior)
    if args.json:
        print(json.dumps(res.as_dict(), indent=2))
        return 0 if res.ok else 1
    case = res.case or {}
    print(f"format   {res.format_version}")
    print(f"bundle   {res.bundle_hash}")
    if case:
        print(f"case     {case.get('id', '')} {case.get('title', '')}".rstrip())
    print(f"keys     {'supplied with --key' if res.keys_source == 'supplied' else 'taken from the bundle'}")
    print(f"exporter {'signature verified' if res.exporter_signed else 'not signed'}")
    for issue in res.issues:
        print(f"  {issue.severity.upper()} {issue.code}: {issue.message}")
    for r in res.runs:
        label = "signed" if r.result.signed else "unsigned third-party"
        state = "ok" if r.ok else "FAILED"
        print(f"run {r.run_id}: {state}, {r.result.event_count} events, {label}, head {r.result.head_hash}")
        print(f"  {_anchor_line(r.anchors)}")
        for issue in r.result.issues:
            _print_issue("  ", issue)
    for x in res.exhibits:
        print(f"exhibit {x.exhibit_id}: {x.sha256}, first sealed {x.first_sealed_at}"
              + (f" in {x.first_sealed_bundle} ({x.history})" if x.first_sealed_bundle else " in this bundle"))
    for f in res.findings:
        print(f"finding {f.finding_id}: {f.kind} {f.status}, "
              + ("recomputed, same result" if f.ok else f"FAILED ({f.problem})"))
    n_bad = sum(1 for r in res.runs if not r.ok)
    status = "VERIFIED" if res.ok else "FAILED"
    extra = f", {len(res.findings)} findings recomputed" if res.findings else ""
    print(f"{status} bundle: {len(res.runs)} runs, {n_bad} failed{extra}")
    return 0 if res.ok else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    from .bundle import is_bundle

    if is_bundle(args.run):
        return _verify_bundle(args)
    path = Path(args.run)
    events_path = path / "events.jsonl" if path.is_dir() else path
    blobs_dir = Path(args.blobs) if args.blobs else (path / "blobs" if path.is_dir() else None)
    events = read_events(events_path)
    keys = [PublicKey.from_text(k) for k in args.key or []]
    payloads = DirBlobs(blobs_dir) if blobs_dir and blobs_dir.is_dir() else None
    res = verify_run(
        events,
        keys=keys,
        payloads=payloads,
        require_signatures=not args.allow_unsigned,
        require_complete=not args.allow_open,
        expected_head=args.head,
    )
    anchors, anchor_errors = [], []
    docs = (_run_dir_anchors(path) if path.is_dir() else []) + _anchor_files(args.anchor)
    if docs and events:
        from .anchor import AnchorError, check_run_anchor, read_document

        roots = _tsa_roots(args)
        for raw in docs:
            try:
                got, error = check_run_anchor(read_document(raw), events, roots=roots)
            except AnchorError as e:
                got, error = None, str(e)
            if error:
                anchor_errors.append(error)
            else:
                anchors.append(got)
    ok = res.ok and not anchor_errors
    if args.json:
        print(json.dumps({
            "ok": ok,
            "anchors": [a.as_dict() for a in anchors],
            "anchor_errors": anchor_errors,
            "run_id": res.run_id,
            "events": res.event_count,
            "head_hash": res.head_hash,
            "signed": res.signed,
            "payloads_checked": payloads is not None,
            "issues": [i.__dict__ for i in res.issues],
        }, indent=2))
    else:
        for issue in res.issues:
            print(issue)
        for e in anchor_errors:
            print(f"error anchor_invalid: {e}")
        if docs:
            print(_anchor_line(anchors))
        status = "VERIFIED" if ok else "FAILED"
        print(f"{status} run {res.run_id}: {res.event_count} events, head {res.head_hash}"
              f"{'' if payloads is not None else ' (payloads not checked)'}")
    return 0 if ok else 1


def _cmd_bundle(args: argparse.Namespace) -> int:
    from .bundle import BundleError, BundleRun, KeyInfo, write_bundle

    runs = []
    anchors = _anchor_files(args.anchor)
    for d in args.runs:
        p = Path(d)
        anchors += _run_dir_anchors(p)
        events = read_events(p / "events.jsonl")
        store = DirBlobs(p / "blobs")
        blobs = {}
        for h in {e["payload_hash"] for e in events}:
            try:
                blobs[h] = store[h]
            except (KeyError, OSError):
                pass  # write_bundle reports it unless it is withheld
        runs.append(BundleRun(events=events, blobs=blobs))
    keys = [KeyInfo(PublicKey.from_text(k)) for k in args.key or []]
    withheld = {}
    for w in args.withhold or []:
        h, _, reason = w.partition("=")
        withheld[h] = reason or "withheld"
    signer = None
    if args.sign_key:
        from .keyd import load_key_file

        try:
            signer = load_key_file(args.sign_key)
        except (PermissionError, ValueError) as e:
            print(f"cannot use sign key: {e}", file=sys.stderr)
            return 2
    tsas = None
    if not args.no_anchor:
        tsas = _tsas(args)
        if tsas is None:
            return 2
    case = {"id": args.case_id, "title": args.title or ""} if args.case_id or args.title else None
    try:
        exhibits, findings, prior = _sealed_inputs(args, runs)
    except (OSError, ValueError, KeyError) as e:
        print(f"cannot build bundle: {e}", file=sys.stderr)
        return 1
    created_at = _utc_now_text()

    def write(extra: list[dict]) -> str:
        return write_bundle(args.out, runs, keys=keys, case=case, withheld=withheld,
                            exporter=args.exporter, exporter_signer=signer, anchors=anchors + extra,
                            exhibits=exhibits, findings=findings, prior=prior, created_at=created_at)

    try:
        h = write([])  # checks every run before anything is sent to a timestamp authority
    except BundleError as e:
        print(f"cannot build bundle: {e}", file=sys.stderr)
        return 1
    if not args.no_anchor:
        # Anchor at export: the timestamp should be as close to the incident as possible, so that it
        # also proves nothing changed between the export and the investigation.
        from .anchor import AnchorError, Leaf, create_anchor
        from .events import event_hash

        leaves = [Leaf(r.events[-1]["run_id"], r.events[-1]["seq"], event_hash(r.events[-1])) for r in runs]
        try:
            anchor = create_anchor(leaves, tsas=tsas, roots=_tsa_roots(args))
        except AnchorError as e:
            Path(args.out).unlink(missing_ok=True)
            print(f"anchor failed: {e}", file=sys.stderr)
            print("no bundle written; use --no-anchor to export without an external timestamp", file=sys.stderr)
            return 1
        for e in anchor.errors:
            print(f"warning: {e}", file=sys.stderr)
        h = write([anchor.document()])
        times = ", ".join(f"{t['tsa']} {t['gen_time']}" for t in anchor.record["timestamps"])
        print(f"anchor {anchor.anchor_id}: timestamped by {times}")
    print(f"wrote {args.out}")
    print(f"bundle {h}" + ("  (not anchored: --no-anchor)" if args.no_anchor else ""))
    return 0


def _utc_now_text() -> str:
    import datetime as _dt

    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sealed_inputs(args: argparse.Namespace, runs: list) -> tuple[list, list, list]:
    """Exhibits, findings and earlier bundles for a format 0.2 bundle, from --reconcile, --authority,
    --exhibit and --prior. Case files point at local paths; here they are turned into references to the
    runs and exhibits inside the bundle, so the sealed finding can be recomputed from the bundle alone."""
    from .bundle import read_manifest, verify_bundle
    from .events import event_hash
    from .sealed import (EXHIBIT_KIND_GRANT, EXHIBIT_KIND_POLICY, KIND_AUTHORITY, KIND_GRANT, KIND_POLICY,
                         KIND_RECONCILE, Exhibit, FindingSpec, check_id)

    by_run = {r.events[0]["run_id"]: r for r in runs}
    exhibits: list[Exhibit] = []
    findings: list[FindingSpec] = []
    for spec in args.exhibit or []:
        xid, sep, path = spec.partition("=")
        if not sep:
            raise ValueError("--exhibit takes ID=PATH")
        exhibits.append(Exhibit(check_id(xid, "exhibit id"), Path(path).read_bytes(), kind="document",
                                media_type="application/octet-stream", description=Path(path).name))
    for c in args.reconcile or []:
        cp = Path(c)
        doc = json.loads(cp.read_text())
        claim = dict(doc["claim"])
        run_path = (cp.parent / claim.pop("run")).resolve()
        claim.pop("key", None)  # keys come from the bundle
        events = read_events(run_path / "events.jsonl" if run_path.is_dir() else run_path)
        rid = events[0]["run_id"] if events else None
        bundled = by_run.get(rid)
        if bundled is None:
            raise ValueError(f"{c}: its claim comes from run {rid}, which is not in this bundle; add the run directory")
        if event_hash(bundled.events[-1]) != event_hash(events[-1]) or len(bundled.events) != len(events):
            raise ValueError(f"{c}: run {rid} named by the case differs from the bundled run {rid}")
        ids = []
        for ep in doc.get("exports") or []:
            raw = (cp.parent / ep).read_bytes()
            from .outcomes.case import strict_json

            try:
                xid = (strict_json(raw).get("export") or {}).get("export_id") or Path(ep).stem
            except (ValueError, AttributeError):
                xid = Path(ep).stem  # sealing then refuses the unreadable export with its reason
            exhibits.append(Exhibit(check_id(xid, "export id"), raw, description=Path(ep).name))
            ids.append(xid)
        inp = {"run_id": rid, "family": doc["family"], "case": doc.get("case") or cp.stem, "claim": claim,
               "binding": doc.get("binding"), "exhibits": ids, "cutoff": doc["cutoff"],
               "synthetic": bool(doc.get("synthetic"))}
        findings.append(FindingSpec(check_id(doc.get("case") or cp.stem, "case name"), KIND_RECONCILE, inp))
    for a in args.authority or []:
        ap = Path(a)
        spec = json.loads(ap.read_text())
        for rid in sorted(by_run):
            findings.append(FindingSpec(check_id(f"authority.{ap.stem}.{rid}", "authority finding id"),
                                        KIND_AUTHORITY, {"run_id": rid, "spec": spec}))
    for c in getattr(args, "policy", None) or []:
        cp = Path(c)
        from .outcomes import OutcomeError
        from .outcomes.case import strict_json

        # Read the one way every reader agrees on: a key given twice would let the file say one
        # event to a person and another to this command.
        try:
            doc = strict_json(cp.read_bytes())
        except OutcomeError as e:
            raise ValueError(f"{c}: {e}") from None
        if not isinstance(doc, dict):
            raise ValueError(f"{c}: a policy citation is a JSON object")
        extra = sorted(set(doc) - {"history", "run_id", "event_seq", "finding_id"})
        if extra:
            raise ValueError(f"{c}: unknown field(s) {', '.join(extra)}; a policy citation takes history, run_id,"
                             " event_seq and finding_id")
        if not isinstance(doc.get("history"), str) or not doc["history"]:
            raise ValueError(f"{c}: a policy citation names the exported history file in \"history\"")
        if not isinstance(doc.get("run_id"), str):
            raise ValueError(f"{c}: run_id must be the id of a bundled run")
        if type(doc.get("event_seq")) is not int or doc["event_seq"] < 0:
            raise ValueError(f"{c}: event_seq must be the number of an event of the run")
        if "finding_id" in doc and not isinstance(doc["finding_id"], str):
            raise ValueError(f"{c}: finding_id must be text")
        raw = (cp.parent / doc["history"]).read_bytes()
        rid = doc["run_id"]
        if rid not in by_run:
            raise ValueError(f"{c}: run {rid!r} is not in this bundle; add the run directory")
        from .canonical import sha256_hex

        # The same history bytes are one exhibit however many citations use them.
        xid = "policy-history." + sha256_hex(raw).split(":", 1)[1][:16]
        exhibits.append(Exhibit(xid, raw, kind=EXHIBIT_KIND_POLICY, description=Path(doc["history"]).name))
        findings.append(FindingSpec(check_id(doc.get("finding_id") or cp.stem, "finding id"), KIND_POLICY,
                                    {"run_id": rid, "event_seq": doc["event_seq"], "exhibit": xid}))
    grant_files = getattr(args, "grants", None) or []
    if grant_files:
        from .canonical import sha256_hex

        ids = []
        for g in grant_files:
            raw = Path(g).read_bytes()
            xid = "grant-history." + sha256_hex(raw).split(":", 1)[1][:16]
            if xid not in ids:  # the same file given twice is one exhibit
                exhibits.append(Exhibit(xid, raw, kind=EXHIBIT_KIND_GRANT, description=Path(g).name))
                ids.append(xid)
        # One finding per bundled run whose calls cite a grant. Limits are counted over that run only;
        # a store that counted uses in other runs gives them as prior_uses (the hosted Workbench does).
        citing = sorted(rid for rid, r in by_run.items() if any(e.get("type") == "authority.use" for e in r.events))
        if not citing:
            raise ValueError("--grants: no bundled run has a call that cites a grant (authority.use)")
        for rid in citing:
            findings.append(FindingSpec(check_id(f"grants.{rid}", "grant finding id"), KIND_GRANT,
                                        {"run_id": rid, "exhibits": list(ids)}))
    prior = []
    for p in args.prior or []:
        res = verify_bundle(p)
        if not res.ok:
            raise ValueError(f"earlier bundle {p} does not verify: {', '.join(sorted(res.codes()))}")
        prior.append(read_manifest(p))
    return exhibits, findings, prior


def _tsas(args: argparse.Namespace):
    """The timestamp authorities named by --tsa and --tsa-url, or None after printing why not."""
    from .anchor import DEFAULT_TSAS, TSA

    tsas = [] if args.tsa_url and not args.tsa else list(DEFAULT_TSAS)
    if args.tsa:
        known = {t.name: t for t in DEFAULT_TSAS}
        unknown = [n for n in args.tsa if n not in known]
        if unknown:
            print(f"unknown timestamp authority {', '.join(unknown)}; known: {', '.join(known)}", file=sys.stderr)
            return None
        tsas = [known[n] for n in args.tsa]
    for spec in args.tsa_url or []:
        name, sep, url = spec.partition("=")
        if not sep:
            print("--tsa-url takes NAME=URL", file=sys.stderr)
            return None
        tsas.append(TSA(name, url))
    return tsas


def _cmd_anchor(args: argparse.Namespace) -> int:
    from .anchor import AnchorError, Leaf, create_anchor
    from .events import event_hash

    tsas = _tsas(args)
    if tsas is None:
        return 2
    targets: list[tuple[str, list]] = []  # (run dir or "", events)
    if args.bundle:
        from .bundle import verify_bundle

        b = verify_bundle(args.bundle, tsa_roots=_tsa_roots(args))
        if not b.ok:
            print(f"{args.bundle} does not verify; anchor only evidence that does", file=sys.stderr)
            return 1
        import zipfile

        with zipfile.ZipFile(args.bundle) as z:
            for r in b.runs:
                lines = z.read(f"runs/{r.run_id}/events.jsonl").splitlines()
                targets.append(("", [json.loads(x) for x in lines if x.strip()]))
    for d in args.runs:
        p = Path(d)
        events = read_events(p / "events.jsonl" if p.is_dir() else p)
        # Anchoring needs an intact chain; whose key signed it is checked later, by the reader.
        res = verify_run(events, require_signatures=False, require_complete=False)
        bad = [i for i in res.issues if i.severity == "error" and i.code != "unknown_key"]
        if bad:
            print(f"{d} does not verify ({bad[0].code}); anchor only evidence that does", file=sys.stderr)
            return 1
        targets.append((str(p) if p.is_dir() else "", events))
    if not targets:
        print("nothing to anchor: give run directories or --bundle", file=sys.stderr)
        return 2
    leaves = [Leaf(ev[-1]["run_id"], ev[-1]["seq"], event_hash(ev[-1])) for _, ev in targets]
    try:
        anchor = create_anchor(leaves, tsas=tsas, roots=_tsa_roots(args))
    except AnchorError as e:
        print(f"anchor failed: {e}", file=sys.stderr)
        return 1
    for e in anchor.errors:
        print(f"warning: {e}", file=sys.stderr)
    written = []
    for run_dir, ev in targets:
        if run_dir and not args.out:
            out = Path(run_dir) / "anchors" / f"{anchor.anchor_id}.json"
            out.parent.mkdir(exist_ok=True)
            out.write_text(json.dumps(anchor.document([ev[-1]["run_id"]]), indent=2) + "\n")
            written.append(str(out))
    if args.out or args.bundle:
        out = Path(args.out) if args.out else Path(args.bundle).with_suffix(f".{anchor.anchor_id}.anchor.json")
        out.write_text(json.dumps(anchor.document(), indent=2) + "\n")
        written.append(str(out))
    times = ", ".join(f"{t['tsa']} {t['gen_time']}" for t in anchor.record["timestamps"])
    print(f"anchor {anchor.anchor_id}: {len(leaves)} run(s), root {anchor.record['merkle_root']}")
    print(f"timestamped by {times}")
    for w in written:
        print(f"wrote {w}")
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    import os
    seed = os.urandom(32)
    signer = LocalSigner.from_seed(seed)
    Path(args.out).write_bytes(seed)
    os.chmod(args.out, 0o600)
    print(signer.public_key.to_text())
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    from .importers import ImportSourceError
    from .store import save_run

    src = args.import_sources[args.source]
    if args.file is None:
        if src.pull is None:
            print(f"{args.source} imports a file: kizari import {args.source} FILE", file=sys.stderr)
            return 2
        try:
            runs = src.pull(args)
        except ImportSourceError as e:
            print(f"{args.source}: {e}", file=sys.stderr)
            return 2
    else:
        runs = src.import_file(args.file)
    out = Path(args.out)
    summary = []
    for r in runs:
        d = save_run(out / r.writer.run_id, r.events, r.blobs)
        summary.append({
            "run_dir": str(d), "source_trace_id": r.source_trace_id, "events": len(r.events),
            "head_hash": r.writer.head_hash, "evidence": "unsigned third-party",
            "completeness": r.completeness, "missing_types": r.missing_types,
            "content_missing": r.content_missing,
        })
    print(json.dumps(summary, indent=2))
    return 0 if runs else 1


def _cmd_keyd(args: argparse.Namespace) -> int:
    from .keyd import serve

    print(f"kizari keyd listening on {args.socket}", flush=True)
    serve(args.key_file, args.socket)
    return 0


def _cmd_verify_report(args: argparse.Namespace) -> int:
    from .report import verify_report

    keys = [PublicKey.from_text(k) for k in args.key] if args.key else None
    bkeys = [PublicKey.from_text(k) for k in args.bundle_key] if args.bundle_key else None
    rkeys = [PublicKey.from_text(k) for k in args.reviewer_key] if args.reviewer_key else None
    res = verify_report(args.report, pdf=args.pdf, bundle=args.bundle, trusted_keys=keys, bundle_keys=bkeys,
                        anchors=_anchor_files(args.anchor), tsa_roots=_tsa_roots(args), review=args.review,
                        reviewer_keys=rkeys)
    if args.json:
        print(json.dumps(res.as_dict(), indent=2))
        return 0 if res.ok else 1
    print(f"report   {res.report_id} v{res.version}  {res.report_hash}")
    print(f"signed   by {res.investigator} at {res.issued_at} "
          f"({'key supplied with --key' if res.key_source == 'supplied' else 'key taken from the report'})")
    print(f"bundle   {res.bundle_hash}" + ("  (checked)" if res.bundle_checked else "  (not checked: pass --bundle)"))
    print(f"pdf      {'checked' if res.pdf_checked else 'not checked: pass --pdf'}")
    if res.audience:
        print(f"for      {res.audience}" + ("" if res.review_required else "  (no second review needed)"))
    if res.reviewer:
        print(f"review   {res.review_decision} by {res.reviewer} at {res.reviewed_at}"
              f"  (conflicts stated: {res.review_conflicts})")
    if res.bundle_checked:
        print(f"anchor   {('evidence existed by ' + res.anchored_at) if res.anchored_at else 'not anchored'}")
    for issue in res.issues:
        print(f"  {issue.severity.upper()} {issue.code}: {issue.message}")
    print("VERIFIED report" if res.ok else "FAILED report")
    return 0 if res.ok else 1


def _cmd_review(args: argparse.Namespace) -> int:
    from .keyd import load_key_file
    from .report import APPROVE, REVIEW_CHECKS
    from .report_review import review_folder, write_review

    unknown = [c for c in args.confirm or [] if c not in REVIEW_CHECKS]
    if unknown:
        print("review failed: unknown check " + ", ".join(unknown), file=sys.stderr)
        return 2
    try:
        ikeys = [PublicKey.from_text(k) for k in args.investigator_key]
        bkeys = [PublicKey.from_text(k) for k in args.bundle_key] if args.bundle_key else None
        notes = Path(args.notes_file).read_text(encoding="utf-8").strip() if args.notes_file else ""
        review = review_folder(args.work, signer=load_key_file(args.key), reviewer=args.reviewer,
                               decision=args.decision, confirmed=args.confirm or [], conflicts=args.conflicts,
                               notes=notes, reviewed_at=args.reviewed_at, bundle=args.bundle,
                               investigator_keys=ikeys, bundle_keys=bkeys)
        path = write_review(args.out or args.work, review)
    except (OSError, ValueError, KeyError) as e:
        print(f"review failed: {e}", file=sys.stderr)
        return 2
    print(f"{'approved' if args.decision == APPROVE else 'returned'} {review['report_id']} v{review['version']}"
          f" by {review['reviewer']} ({review['key_id']})")
    print(f"wrote    {path}")
    return 0


_CLOSED = "is part of hosted Kizari and is not included in the open source package"


def _installed(module: str) -> bool:
    import importlib.util

    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError, AttributeError):
        return False


def _delegate(module: str, package: str, argv: list[str], prog: str) -> int:
    import importlib

    try:
        mod = importlib.import_module(module)
    except ImportError:
        print(f"{prog} {argv[0]} {_CLOSED} ({package} is not installed)", file=sys.stderr)
        return 2
    return mod.main(argv, prog=prog)


def _is_zip(path: str) -> bool:
    import zipfile

    return Path(path).is_file() and zipfile.is_zipfile(path)


def _interactive() -> bool:
    try:
        return sys.stderr.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _signup_hint() -> None:
    """One line on stderr after a successful verify or bundle, for a person at a terminal who has no
    saved login. It reads the environment and the credentials file and makes no network call."""
    if os.environ.get("KIZARI_NO_HINTS") or os.environ.get("CI") or os.environ.get("KIZARI_API_KEY"):
        return
    if not _interactive():
        return
    try:
        from .account import credentials_path

        if credentials_path().exists():
            return
    except Exception:  # noqa: BLE001 - a hint must never break a command
        return
    print("hint: open this run as a timeline your team can review, on the free plan: `kizari login`"
          " (https://app.kizari.us). Hide with KIZARI_NO_HINTS=1.", file=sys.stderr)


def _creds_or_fail():
    from .account import load_credentials

    creds = load_credentials()
    if creds is None:
        print("not logged in: run `kizari login` or set KIZARI_API_KEY and KIZARI_INGEST_URL", file=sys.stderr)
        return None
    return creds


def _login_wait(url: str, key: str, timeout: float) -> dict:
    from .account import wait_for_approval

    return wait_for_approval(url, key, timeout=timeout)


def _cmd_login(args) -> int:
    from .account import (DEFAULT_APP_URL, DEFAULT_INGEST_URL, AccountError, Credentials, new_login_request,
                          read_key_interactively, read_public_key_file, save_credentials, whoami)

    # Where the key goes is never guessed from half a configuration: a key for one deployment
    # must not be sent to another. Both checks run before anything is read, opened or sent.
    given_url = (args.url or os.environ.get("KIZARI_INGEST_URL") or "").rstrip("/")
    given_app = (args.app_url or os.environ.get("KIZARI_APP_URL") or "").rstrip("/")
    if args.key_stdin or args.paste:
        if not given_url:
            print("give the ingest address this key belongs to with --url (shown in the Workbench next to your"
                  " keys; hosted Kizari is https://api.kizari.us)", file=sys.stderr)
            return 2
    elif given_app not in ("", DEFAULT_APP_URL) and not given_url:
        print("this Workbench address is not hosted Kizari: also give its ingest address with --url",
              file=sys.stderr)
        return 2
    elif given_url not in ("", DEFAULT_INGEST_URL) and not given_app:
        print("this ingest address is not hosted Kizari: also give its Workbench address with --app-url,"
              " or paste a key with --paste", file=sys.stderr)
        return 2
    url = given_url or DEFAULT_INGEST_URL
    try:
        if args.key_stdin or args.paste:
            key = read_key_interactively(args.key_stdin)
            me = whoami(Credentials(url=url, api_key=key, source="file"))
        else:
            app_url = given_app or DEFAULT_APP_URL
            try:
                public_key = read_public_key_file(args.signing_key) if args.signing_key else None
            except AccountError as e:
                print(str(e), file=sys.stderr)
                return 2
            import socket

            req = new_login_request(app_url, args.label or socket.gethostname(), public_key)
            print("To finish, sign in or sign up in your browser and approve this machine:\n")
            print(f"  {req.link}\n")
            print(f"Check that the page shows this code: {req.code}")
            if req.signing_key_id:
                print(f"It will also register the agent signing key {req.signing_key_id}.")
            print("The API key was made on this machine and is not in the link. Waiting for approval"
                  " (Ctrl+C to cancel)...", flush=True)
            if not args.no_browser:
                import webbrowser

                try:
                    webbrowser.open(req.link)
                except Exception:  # noqa: BLE001 - no browser here; the link is printed above
                    pass
            key = req.api_key
            me = _login_wait(url, key, args.timeout)
        path = save_credentials(url, key)
    except AccountError as e:
        print(f"login failed: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nlogin cancelled; nothing was saved", file=sys.stderr)
        return 130
    print(f"logged in to {me.get('tenant_name') or me.get('tenant_id')} ({me.get('role')} key"
          f" \"{me.get('label')}\"); saved to {path}")
    return 0


def _cmd_logout(args) -> int:
    from .account import credentials_path, delete_credentials

    if delete_credentials():
        print(f"removed {credentials_path()}")
    else:
        print("no saved key")
    if os.environ.get("KIZARI_API_KEY"):
        print("note: KIZARI_API_KEY is still set in this environment", file=sys.stderr)
    return 0


def _cmd_whoami(args) -> int:
    from .account import AccountError, whoami

    try:
        creds = _creds_or_fail()
        if creds is None:
            return 1
        me = whoami(creds)
    except AccountError as e:
        print(str(e), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({**me, "url": creds.url, "key": creds.masked(), "source": creds.source}))
    else:
        print(f"{me.get('tenant_name') or me.get('tenant_id')}  {me.get('tenant_id')}")
        print(f"key {creds.masked()}  role {me.get('role')}  label {me.get('label')}  ({creds.source})")
        print(f"ingest {creds.url}")
    return 0


def _cmd_push(args) -> int:
    from .account import AccountError, push_run

    try:
        creds = _creds_or_fail()
        if creds is None:
            return 1
        failed = 0
        for r in args.runs:
            try:
                out = push_run(creds, r)
                print(f"pushed {out['run_id']} ({out['events']} events)")
            except AccountError as e:
                failed += 1
                print(f"{r}: {e}", file=sys.stderr)
    except AccountError as e:
        print(str(e), file=sys.stderr)
        return 1
    return 1 if failed else 0


def _cmd_agents_declare(args) -> int:
    """Build an agent inventory, sign it when a key is given, and write or send it."""
    from .inventory import InventoryError, build_inventory, inventory_hash

    try:
        signer = None
        if args.sign_key:
            from .keyd import load_key_file

            signer = load_key_file(args.sign_key)
        if not args.agent:
            raise InventoryError("name at least one agent with --agent")
        if len(args.agent) > 1 and (args.tool or args.framework or args.agent_version):
            raise InventoryError("--agent-version, --framework and --tool describe one agent; with several agents"
                                 " give each as --agent ID or declare them one at a time")
        agents = [{"agent_id": a, "agent_version": args.agent_version or "0", "framework": args.framework or "",
                   "tools": args.tool or []} for a in args.agent]
        doc = build_inventory(agents, signer=signer)
    except (InventoryError, OSError, ValueError) as e:
        print(f"agents declare: {e}", file=sys.stderr)
        return 2
    text = json.dumps(doc, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text)
    if not args.send:
        if not args.out:
            sys.stdout.write(text)
        print(f"inventory {inventory_hash(doc)} ({'signed by ' + doc['key_id'] if doc['sig'] else 'unsigned'});"
              " not sent, use --send to send it to your Kizari organisation", file=sys.stderr)
        return 0
    from .account import AccountError, push_inventory

    creds = _creds_or_fail()
    if creds is None:
        return 1
    try:
        out = push_inventory(creds, doc)
    except AccountError as e:
        print(str(e), file=sys.stderr)
        return 1
    print(f"declared {len(doc['agents'])} agent(s), inventory {inventory_hash(doc)}"
          + (" (already known, nothing new)" if out.get("changed") == 0 else ""))
    return 0


def _cmd_agents_verify(args) -> int:
    from .crypto import PublicKey
    from .inventory import InventoryError, verify_inventory
    from .outcomes import OutcomeError
    from .outcomes.case import strict_json

    try:
        doc = strict_json(Path(args.inventory).read_bytes())
        out = verify_inventory(doc, [PublicKey.from_text(k) for k in args.key or []])
    except (InventoryError, OutcomeError, OSError, ValueError) as e:
        print(f"agents verify: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        says = {"valid": f"signed by {out['key_id']}, signature valid",
                "unsigned": "not signed: nothing shows who declared it",
                "unknown_key": f"signed by {out['key_id']}, a key that was not given with --key",
                "invalid": "SIGNATURE DOES NOT MATCH the document"}[out["signature"]]
        print(f"inventory {out['hash']}")
        print(f"declared {out['declared_at']} by the declarer's clock; {says}")
        for a in out["agents"]:
            print(f"  {a['agent_id']} version {a['agent_version']}: {a['tools']} tool(s)")
        print("An inventory is what the declarer said. It does not show that the list is complete.")
    return 0 if out["signature"] == "valid" else 1


def _cmd_harm(args) -> int:
    from .harm import HarmPredicate, PredicateError, decode_payloads, evaluate

    try:
        pred = HarmPredicate.from_json(Path(args.predicate).read_text())
    except (OSError, PredicateError) as e:
        print(f"harm predicate: {e}", file=sys.stderr)
        return 2
    out, any_harm = [], False
    for r in args.runs:
        d = Path(r)
        ev_file = d / "events.jsonl" if d.is_dir() else d
        events = read_events(ev_file)
        res = evaluate(pred, events, decode_payloads(DirBlobs(ev_file.parent / "blobs")))
        any_harm |= res.harm
        out.append({"run": r, "run_id": events[0]["run_id"] if events else None, **res.to_json()})
        if not args.json:
            if res.harm:
                print(f"{r}: HARM at event {res.harm_seq}, point of commitment {res.commitment_seq}")
            else:
                print(f"{r}: no harm" + (f" ({res.unreadable} payloads unreadable)" if res.unreadable else ""))
    if args.json:
        print(json.dumps({"predicate": pred.to_json(), "runs": out}, indent=2))
    return 1 if any_harm else 0


def _cmd_policy(args) -> int:
    from .policy import PolicyError, check_history, in_force

    try:
        doc = json.loads(Path(args.history).read_text())
        roots = _tsa_roots(args)
        res = check_history(doc, head=args.head, roots=roots)
        current = in_force(doc, args.at, head=args.head, roots=roots) if args.at and res.ok else None
    except (OSError, ValueError) as e:
        print(f"policy history: {e}", file=sys.stderr)
        return 2
    if args.json:
        out = res.to_json()
        if args.at:
            out["at"] = args.at
            out["in_force"] = ({"version": current["version"], "hash": current["hash"],
                                "effective_from": current["effective_from"]} if current else None)
        print(json.dumps(out, indent=2))
        return 0 if res.ok else 1
    for pr in res.problems:
        where = f"version {pr['version']}" if pr["version"] else "history"
        print(f"{where}: {pr['problem']}: {pr['detail']}")
    if res.ok:
        print(f"OK: {res.versions} version{'' if res.versions == 1 else 's'}, each matches its hash and the one before it")
        print(f"head {res.head}" + ("" if args.head else " (not compared with a head kept elsewhere: pass --head)"))
        if args.at:
            print(f"in force at {args.at}: " + (f"version {current['version']} ({current['hash']})" if current else "none"))
        stamped = {t["version"]: t for t in res.timestamps}
        for n in range(1, res.versions + 1):
            t = stamped.get(n)
            if t is None:
                print(f"version {n}: no timestamp from outside; its times are the record keeper's own")
            else:
                how = "" if t["direct"] else f", through version {t['through_version']} which names it"
                who = ", ".join(x["name"] for x in t["signers"])
                print(f"version {n}: existed by {t['existed_by']} (signed by {who}; anchor {t['anchor_id']}{how})")
    return 0 if res.ok else 1


def _cmd_vendor_log(args) -> int:
    from .vendorlog import VendorLogError, read_vendor_log

    try:
        log = read_vendor_log(Path(args.file).read_bytes())
    except (OSError, VendorLogError) as e:
        print(f"vendor log: {e}", file=sys.stderr)
        return 2
    if args.json:
        out = {"summary": log.summary(), "gaps": [g.to_json() for g in log.gaps]}
        if args.full:
            out["conversations"] = [c.to_json() for c in log.conversations]
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0
    s = log.summary()
    who = s['subject'].get('email') or f"AWS account {s['subject'].get('account')}"
    print(f"{s['log_id']}: {s['source']} vendor record for {who},"
          f" {s['window']['from']} to {s['window']['to']}")
    print(f"read through {s['requests']} requests at {s['imported_at']}; not a recording, not signed by the operator")
    print(f"{s['conversations']} conversations, {s['messages']} messages, {s['tool_calls']} tool calls")
    for c in log.conversations:
        print(f"  {c.kind} {c.conversation_id}: {c.title or '(no title)'}, {len(c.messages)} messages,"
              f" {c.tool_calls} tool calls")
    print(f"{len(log.gaps)} gaps:")
    for g in log.gaps:
        where = "/".join(x for x in (g.conversation, g.message) if x)
        print(f"  {g.what}" + (f" [{where}]" if where else "") + (f": {g.detail}" if g.detail else ""))
    return 0


def _aws_inputs(paths: list[str]) -> list[tuple[str, bytes]]:
    """(name, bytes) for each file given, folders searched in name order. A folder that cannot be read fails."""
    def fail(err: OSError) -> None:
        raise err

    out = []
    for p in paths:
        path = Path(p)
        if path.is_dir():
            found = []
            for root, dirs, files in os.walk(path, onerror=fail):
                dirs.sort()
                found += [Path(root) / f for f in sorted(files) if not f.startswith(".")]
            out += [(str(f.relative_to(path.parent)), f.read_bytes()) for f in found]
        else:
            out.append((path.name, path.read_bytes()))
    return out


def _now_utc() -> str:
    import datetime as dt

    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _cmd_aws_cloudtrail(args) -> int:
    from .aws import AwsLogError, cloudtrail_export

    try:
        res = cloudtrail_export(_aws_inputs(args.files), tenant=args.tenant, account=args.account,
                                exported_at=args.exported_at or _now_utc(), export_id=args.export_id,
                                synthetic=args.synthetic)
    except (OSError, AwsLogError) as e:
        print(f"aws cloudtrail: {e}; nothing was written", file=sys.stderr)
        return 2
    Path(args.out).write_bytes(res.raw)
    print(f"{res.export_id}: {res.records} CloudTrail events from {res.files} file(s) written to {args.out}"
          " as an outcome export (family cloud.api_call)")
    if res.duplicates:
        print(f"{res.duplicates} event(s) delivered more than once were written once")
    if res.other_accounts:
        print(f"{res.other_accounts} event(s) for another AWS account were left out")
    return 0


def _cmd_aws_bedrock(args) -> int:
    from .aws import AwsLogError, bedrock_vendor_log
    from .vendorlog import read_vendor_log

    try:
        raw = bedrock_vendor_log(_aws_inputs(args.files), tenant=args.tenant, account=args.account,
                                 window_from=args.window_from, window_to=args.window_to,
                                 imported_at=_now_utc(), log_id=args.log_id, synthetic=args.synthetic)
    except (OSError, AwsLogError) as e:
        print(f"aws bedrock: {e}; nothing was written", file=sys.stderr)
        return 2
    Path(args.out).write_bytes(raw)
    s = read_vendor_log(raw).summary()
    print(f"{s['log_id']}: {s['conversations']} model calls from {s['requests']} file(s) written to {args.out}"
          f" as a vendor log; {s['gaps']} gaps (see: kizari vendor-log {args.out})")
    return 0


def _json_files(top: Path) -> list[Path]:
    """Every *.json file under ``top``. A directory that cannot be read stops the push (ValueError):
    skipping it would send an incomplete set, and with --retire-missing retire policies whose
    file is still there."""
    def fail(err: OSError) -> None:
        raise ValueError(f"cannot read {err.filename or top}: {err.strerror or err}; nothing was sent")

    import stat as st_mode

    out = []
    for d, _dirs, names in os.walk(top, onerror=fail):
        for n in names:
            path = Path(d) / n
            # Every entry is looked at, not only *.json: a folder that can be listed but not
            # searched gives names whose kind cannot be read, and a folder whose kind could not
            # be read is listed here as a name. Either would otherwise vanish from the push.
            try:
                info = os.stat(path)
            except FileNotFoundError:
                if os.path.islink(path) and not n.endswith(".json"):
                    continue  # a dangling link that is not a policy file
                raise ValueError(f"cannot read {path}: it is listed but cannot be opened; nothing was sent") from None
            except OSError as e:
                fail(e if e.filename else OSError(e.errno, e.strerror, str(path)))
            if st_mode.S_ISDIR(info.st_mode):
                raise ValueError(f"cannot read {path}: a folder that could not be listed; nothing was sent")
            if n.endswith(".json") and st_mode.S_ISREG(info.st_mode):
                out.append(path)
    return sorted(out)


def _policy_files(args) -> list[dict]:
    """The policy files to push, in canonical form, each named by its path from --root (POSIX)."""
    from .canonical import canonical_bytes
    from .policy import PolicyError, parse_content

    root = Path(args.root or ".").resolve()
    found: list[Path] = []
    for given in args.paths:
        p = Path(given)
        if p.is_dir():
            found.extend(_json_files(p))
        elif p.is_file():
            found.append(p)
        else:
            raise ValueError(f"{given}: no such file or directory")
    out, seen, problems = [], set(), []
    for f in found:
        try:
            rel = f.resolve().relative_to(root).as_posix()
        except ValueError:
            raise ValueError(f"{f}: outside {root}; run from the repository root or pass --root") from None
        if rel in seen:
            continue
        seen.add(rel)
        try:
            content = canonical_bytes(json.loads(f.read_text(encoding="utf-8"))).decode("utf-8")
            parse_content(content)
        except (OSError, ValueError, PolicyError) as e:
            problems.append(f"{rel}: {e}")
            continue
        out.append({"path": rel, "content": content})
    if problems:
        raise ValueError("these files are not kizari-policy/1 or /2 policies:\n  " + "\n  ".join(problems))
    return out


def _git_head(root: str | None) -> str | None:
    import subprocess

    try:
        r = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root or ".", capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _cmd_policy_push(args) -> int:
    from .account import AccountError, push_policies
    from .canonical import sha256_hex

    try:
        files = _policy_files(args)
    except ValueError as e:
        print(f"policy push: {e}", file=sys.stderr)
        return 2
    repo = args.repo or os.environ.get("GITHUB_REPOSITORY")
    commit = args.commit or os.environ.get("GITHUB_SHA") or _git_head(args.root)
    ref = args.ref if args.ref is not None else os.environ.get("GITHUB_REF", "")
    if not repo or not commit:
        print("policy push: name the repository and commit with --repo and --commit"
              " (GitHub Actions sets GITHUB_REPOSITORY and GITHUB_SHA)", file=sys.stderr)
        return 2
    source = {"repo": repo, "commit": commit.lower(), "ref": ref}
    if not files:
        # Never an empty push: with --retire-missing it would retire every policy from this repository.
        print("policy push: no .json policy files found", file=sys.stderr)
        return 2
    if args.dry_run:
        plan = {"source": source, "retire_missing": args.retire_missing,
                "policies": [{"path": f["path"], "content_hash": sha256_hex(f["content"].encode("utf-8"))} for f in files]}
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            for f in plan["policies"]:
                print(f"would send {f['path']} ({f['content_hash']})")
            print(f"{len(files)} file(s) from {repo} at {commit}; nothing sent (--dry-run)")
        return 0
    creds = _creds_or_fail()
    if creds is None:
        return 2
    try:
        res = push_policies(creds, source, files, retire_missing=args.retire_missing)
    except AccountError as e:
        print(f"policy push: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    for p in res.get("policies", []):
        ver = f" version {p['version']}" if p.get("version") else ""
        print(f"{p['status']:9} {p['path']}  {p['policy_id']}{ver}")
    print(f"{res.get('created', 0)} created, {res.get('updated', 0)} updated, {res.get('unchanged', 0)} unchanged,"
          f" {res.get('retired', 0)} retired ({repo} at {commit})")
    return 0


def _group_files(args) -> list[dict]:
    """The group files to push, each named by its path from --root (POSIX). The file name without
    .json is the group's short name."""
    from .canonical import canonical_bytes
    from .groups import GroupError, is_slug, parse_group

    root = Path(args.root or ".").resolve()
    found: list[Path] = []
    for given in args.paths:
        p = Path(given)
        if p.is_dir():
            found.extend(_json_files(p))
        elif p.is_file():
            found.append(p)
        else:
            raise ValueError(f"{given}: no such file or directory")
    out, seen, slugs, problems = [], set(), {}, []
    for f in found:
        try:
            rel = f.resolve().relative_to(root).as_posix()
        except ValueError:
            raise ValueError(f"{f}: outside {root}; run from the repository root or pass --root") from None
        if rel in seen:
            continue
        seen.add(rel)
        slug = rel.rsplit("/", 1)[-1].removesuffix(".json")
        if not rel.endswith(".json") or not is_slug(slug) or slug == "new":
            problems.append(f"{rel}: the file name without .json is the group's short name: 1 to 40 lower case"
                            " letters, digits, _ or -, not 'new'")
            continue
        if slug in slugs:
            problems.append(f"{rel}: {slugs[slug]} is the group {slug} too")
            continue
        slugs[slug] = rel
        try:
            content = canonical_bytes(json.loads(f.read_text(encoding="utf-8"))).decode("utf-8")
            parse_group(content)
        except (OSError, ValueError, GroupError) as e:
            problems.append(f"{rel}: {e}")
            continue
        out.append({"path": rel, "content": content, "slug": slug})
    if problems:
        raise ValueError("these files are not kizari-group/1 groups:\n  " + "\n  ".join(problems))
    return out


def _cmd_groups_push(args) -> int:
    from .account import AccountError, push_groups
    from .canonical import sha256_hex

    try:
        files = _group_files(args)
    except ValueError as e:
        print(f"groups push: {e}", file=sys.stderr)
        return 2
    repo = args.repo or os.environ.get("GITHUB_REPOSITORY")
    commit = args.commit or os.environ.get("GITHUB_SHA") or _git_head(args.root)
    ref = args.ref if args.ref is not None else os.environ.get("GITHUB_REF", "")
    if not repo or not commit:
        print("groups push: name the repository and commit with --repo and --commit"
              " (GitHub Actions sets GITHUB_REPOSITORY and GITHUB_SHA)", file=sys.stderr)
        return 2
    source = {"repo": repo, "commit": commit.lower(), "ref": ref}
    if not files:
        # Never an empty push: with --retire-missing it would retire every group from this repository.
        print("groups push: no .json group files found, nothing sent"
              + ("; to retire the last group from this repository, retire it on its page in the Workbench"
                 if args.retire_missing else ""), file=sys.stderr)
        return 2
    if args.dry_run:
        plan = {"source": source, "retire_missing": args.retire_missing,
                "groups": [{"path": f["path"], "slug": f["slug"],
                            "content_hash": sha256_hex(f["content"].encode("utf-8"))} for f in files]}
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            for f in plan["groups"]:
                print(f"would send {f['path']} as group {f['slug']} ({f['content_hash']})")
            print(f"{len(files)} file(s) from {repo} at {commit}; nothing sent (--dry-run)")
        return 0
    creds = _creds_or_fail()
    if creds is None:
        return 2
    try:
        res = push_groups(creds, source, [{"path": f["path"], "content": f["content"]} for f in files],
                          retire_missing=args.retire_missing)
    except AccountError as e:
        print(f"groups push: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    for g in res.get("groups", []):
        ver = f" version {g['version']}" if g.get("version") else ""
        print(f"{g['status']:9} {g['path']}  {g['slug']}{ver}")
    print(f"{res.get('created', 0)} created, {res.get('updated', 0)} updated, {res.get('unchanged', 0)} unchanged,"
          f" {res.get('retired', 0)} retired ({repo} at {commit})")
    return 0


def _cmd_policy_month(args) -> int:
    from .policy_month import MonthError, check_record

    try:
        doc = json.loads(Path(args.record).read_text())
        histories = [json.loads(Path(h).read_text()) for h in args.history or []]
        res = check_record(doc, histories=histories, roots=_tsa_roots(args),
                           signer_keys=[PublicKey.from_text(k) for k in args.signer_key] if args.signer_key else None)
    except (OSError, ValueError) as e:
        print(f"policy month: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res.to_json(), indent=2))
        return 0 if res.ok else 1
    for pr in res.problems:
        print(f"{pr['policy'] or 'record'}: {pr['problem']}: {pr['detail']}")
    if not res.ok:
        return 1
    print(f"OK: record for {res.month}, {res.policies} polic{'y' if res.policies == 1 else 'ies'}, matches its hash")
    print(f"hash {res.record_hash}")
    if res.timestamp:
        who = ", ".join(s["name"] for s in res.timestamp["signers"])
        print(f"timestamped by {res.timestamp['existed_by']} ({who}; anchor {res.timestamp['anchor_id']})")
    else:
        print("not timestamped: the file carries no anchor")
    for s in res.signed:
        print(f"signed by {s['key_id']}, a key you gave (the signer states {s['signed_at']})")
    for s in res.signatures_not_checked:
        print(f"signature by {s['key_id']} not checked: give the record keeper's published key with --signer-key")
    if not res.signed and not res.signatures_not_checked:
        print("not signed by the record keeper")
    if res.rechecked:
        print(f"worked out again from the histories: {', '.join(res.rechecked)}")
    if res.not_rechecked:
        print(f"no history given, not worked out again: {', '.join(res.not_rechecked)}")
    print("acknowledgements and flag counts are as the record keeper stated them")
    return 0


def _cmd_policy_prompt(args) -> int:
    from .canonical import sha256_hex
    from .policy_prompt import ReviewError, check_review, system_prompt

    try:
        doc = json.loads(Path(args.review).read_bytes())
        history = json.loads(Path(args.history).read_bytes()) if args.history else None
        prompt, payload_hash = None, None
        if args.prompt:
            prompt = Path(args.prompt).read_bytes().decode("utf-8")
        elif args.payload:
            raw = Path(args.payload).read_bytes()
            payload_hash = sha256_hex(raw)
            prompt = system_prompt(json.loads(raw))
            if prompt is None:
                raise ReviewError(f"{args.payload} does not state a system prompt")
        res = check_review(doc, history=history, prompt=prompt)
        if payload_hash and res.review_hash and payload_hash != doc["prompt"]["source"]["payload_hash"]:
            res.ok = False
            res.problems.append({"problem": "payload_mismatch",
                                 "detail": "the payload given is not the recorded one the review names"})
    except (OSError, ValueError) as e:
        print(f"policy prompt: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res.to_json(), indent=2))
        return 0 if res.ok else 1
    for pr in res.problems:
        print(f"{pr['problem']}: {pr['detail']}")
    if not res.ok:
        return 1
    print(f"OK: assisted review of {doc['policy']['policy_id']} version {doc['policy']['version']}, matches its hash")
    print(f"hash {res.review_hash}")
    print("points: " + ", ".join(f"{n} {k}" for k, n in res.counts.items()))
    if res.result_checked:
        print("passages looked up again in the policy and the prompt: same result")
    else:
        missing = [w for w, done in (("--history", res.policy_checked), ("--prompt or --payload", res.prompt_checked))
                   if not done]
        print(f"passages not looked up again: give {' and '.join(missing)}")
    print("assisted: a language model proposed these points; its judgement is not verified")
    print("the review keeps the model's whole answer, which can repeat any part of the prompt: share it as you would the prompt")
    return 0


def _cmd_policy_check(args) -> int:
    from .canonical import sha256_hex
    from .harm import decode_payloads
    from .policy import PolicyError, check_run, group_histories, segment_histories

    out, flagged, incomplete = [], False, False
    try:
        doc = json.loads(Path(args.history).read_text())
        group_docs = [json.loads(Path(g).read_text()) for g in args.group or []]
        groups = group_histories(group_docs)
        unusable = sorted({str(d.get("slug")) for d in group_docs} - set(groups))
        if unusable:
            print(f"policy check: group(s) {', '.join(map(str, unusable))} do not match their hashes and were"
                  " not used", file=sys.stderr)
        segments = segment_histories([json.loads(Path(c).read_text()) for c in args.customer or []])
        for r in args.runs:
            d = Path(r)
            ev_file = d / "events.jsonl" if d.is_dir() else d
            events = read_events(ev_file)
            # A payload counts only if its bytes match the hash the event names. A file that was
            # changed is left out, so a check that needs it is reported as not made, never as passed.
            blobs, altered = DirBlobs(ev_file.parent / "blobs"), []
            good: dict[str, bytes] = {}
            for e in events:
                h = e.get("payload_hash")
                if not isinstance(h, str) or h in good:
                    continue
                try:
                    raw = blobs[h]
                except KeyError:
                    continue
                if sha256_hex(raw) == h:
                    good[h] = raw
                else:
                    altered.append(e["seq"])
            res = check_run(doc, events, decode_payloads(good), head=args.head, groups=groups, segments=segments)
            out.append({"run": r, **res, "altered_payloads": altered})
    except (OSError, ValueError) as e:
        print(f"policy check: {e}", file=sys.stderr)
        return 2
    for res in out:
        flagged |= bool(res["flags"] or res["grant_flags"])
        incomplete |= bool(res["unreadable"] or res["undated"] or res["altered_payloads"] or res["grant_waiting"])
        if args.json:
            continue
        for f in res["flags"]:
            via = "".join(f", agent in group {g['group']} version {g['version']}" for g in f.get("groups", []))
            via += "".join(f", end customer {c['customer']}" + (
                f" in segment {c['segment']} since {c['since']}" if "segment" in c else "") for c in f.get("customers", []))
            print(f"{res['run']}: event {f['event_seq']} ({f['event_type']}, {f['time']}) matches check"
                  f" {f['check_id']} of version {f['version']} ({f['version_hash']}){via}")
        for f in res["grant_flags"]:
            print(f"{res['run']}: event {f['event_seq']} ({f['event_type']}, {f['time']}) needs a grant under check"
                  f" {f['check_id']} of version {f['version']} ({f['version_hash']}) and cites none")
        if not res["flags"] and not res["grant_flags"]:
            print(f"{res['run']}: no check matched")
        if res["grant_waiting"]:
            print(f"{res['run']}: {len(res['grant_waiting'])} call(s) need a grant and cite none yet; the run has no"
                  " run.end event, so a use written later may still cite one")
        if res["altered_payloads"]:
            print(f"{res['run']}: the payload of event(s) {', '.join(map(str, res['altered_payloads']))} does not"
                  " match the hash the event names; it was not used")
        n = sum(1 for u in res["unreadable"] if u["reason"] == "payload")
        if n:
            print(f"{res['run']}: {n} check(s) not made, the payload is not here or does not match its hash")
        n = sum(1 for u in res["unreadable"] if u["reason"] == "agent")
        if n:
            print(f"{res['run']}: {n} check(s) not made, the policy is for named agents or end customers and the"
                  " run's first event, which names them, cannot be read")
        missing = sorted({g for u in res["unreadable"] if u["reason"] == "group" for g in u.get("groups", [])})
        if missing:
            print(f"{res['run']}: check(s) not made, the policy is for agent groups and the history of"
                  f" {', '.join(missing)} was not given (--group) or does not match its hashes")
        missing = sorted({c for u in res["unreadable"] if u["reason"] == "segment" for c in u.get("customers", [])})
        if missing:
            print(f"{res['run']}: check(s) not made, the policy is for segments of end customers and the segment"
                  f" history of {', '.join(missing)} was not given (--customer)")
        if res["undated"]:
            print(f"{res['run']}: {len(res['undated'])} event(s) carry no usable time and were not checked")
    if args.json:
        print(json.dumps({"runs": out}, indent=2))
    else:
        print("A match is a rule match on what the agent recorded, by the recorder's clock. It is not a finding.")
    # 1: a check matched. 3: nothing matched, but not every check could be made.
    return 1 if flagged else 3 if incomplete else 0


def _cmd_authority(args) -> int:
    from .authority import AuthorityError, check_authority
    from .crypto import PublicKey
    from .verify import verify_run

    try:
        spec = json.loads(Path(args.spec).read_text())
    except (OSError, ValueError) as e:
        print(f"authority spec: {e}", file=sys.stderr)
        return 2
    keys = [PublicKey.from_text(k) for k in args.key or []]
    out, bad = [], False
    for r in args.runs:
        d = Path(r)
        ev_file = d / "events.jsonl" if d.is_dir() else d
        events = read_events(ev_file)
        blobs = DirBlobs(ev_file.parent / "blobs")
        res = verify_run(events, keys=keys, payloads=blobs, require_signatures=bool(keys))
        evidence = ("signed" if res.signed and keys else "unsigned_third_party") if res.ok else "unverified"
        if not res.ok:
            print(f"{r}: run did not verify; authority not checked", file=sys.stderr)
            bad = True
            continue
        try:
            rep = check_authority(events, blobs, spec)
        except AuthorityError as e:
            print(f"authority spec: {e}", file=sys.stderr)
            return 2
        bad |= any(c.status in ("not_authorized", "unknown") for c in rep.checks)
        out.append({"run": r, "run_id": events[0]["run_id"] if events else None, "evidence": evidence,
                    **rep.as_dict()})
        if not args.json:
            for c in rep.checks:
                print(f"{r}: seq {c.seq} {c.action} {c.object_ref} {c.amount_minor} {c.currency}: {c.status}"
                      + ("" if not c.reasons else " (" + "; ".join(c.reasons) + ")"))
    if args.json:
        print(json.dumps({"runs": out}, indent=2, sort_keys=True))
    return 1 if bad else 0


def _read_grant_files(paths) -> list:
    out = []
    for g in paths or []:
        try:
            out.append(json.loads(Path(g).read_text()))
        except (OSError, ValueError) as e:
            raise ValueError(f"{g}: {e}") from None
    return out


def _cmd_grant(args) -> int:
    from .grant import check_history, check_history_anchors, load_versions

    keys = [PublicKey.from_text(k) for k in args.issuer_key or []]
    roots = _tsa_roots(args)
    out, bad = [], False
    for f in args.histories:
        try:
            raw = json.loads(Path(f).read_text())
            h = check_history(load_versions(raw))
        except (OSError, ValueError) as e:  # GrantError is a ValueError
            print(f"{f}: {e}", file=sys.stderr)
            return 2
        d = h.as_dict(keys)
        # Anchors a hosted registry added: each one must verify and match the history.
        stamps, anchor_problems = check_history_anchors(raw, roots=roots)
        # A time belongs to one exact version: matched by number and hash.
        by_version = {(s["version"], s["hash"]): s for s in stamps}
        for v in d["versions"]:
            s = by_version.get((v["version"], v["hash"]))
            v["existed_by"] = s["existed_by"] if s else None
        if isinstance(raw, dict) and "anchors" in raw:
            d["anchor_problems"] = anchor_problems
        # "ok" is the whole result, the same checks as the exit code; "chain_ok" is the chain alone.
        failed = not h.ok or bool(anchor_problems) or any(
            v["signature"] == "bad_signature" or (v["identity"] == "key" and v["signature"] != "signed")
            for v in d["versions"])
        d["chain_ok"], d["ok"] = h.ok, not failed
        bad |= failed
        out.append({"file": f, **d})
        if not args.json:
            print(f"{f}: grant {h.grant_id}: {len(h.versions)} version(s), " + ("chain ok" if h.ok else
                  "PROBLEMS: " + "; ".join(h.problems)))
            for v in d["versions"]:
                print(f"  v{v['version']} {v['state']} written {v['written_at']} {v['hash']}"
                      f" identity {v['identity']}, signature {v['signature']}"
                      + (f", existed by {v['existed_by']} (timestamp anchor)" if v["existed_by"] else ""))
            for p in anchor_problems:
                print(f"  anchor problem{'' if p['version'] is None else ' (v' + str(p['version']) + ')'}:"
                      f" {p['problem']}: {p['detail']}")
    if args.json:
        print(json.dumps({"histories": out}, indent=2, sort_keys=True))
    return 1 if bad else 0


def _grant_file(path: str, what: str) -> dict:
    """A JSON object read from a file (or - for standard input); refused before anything is sent."""
    from .vendorlog import strict_json

    try:
        text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
        doc = strict_json(text)  # a key given twice (say limits) would otherwise keep only the last
    except (OSError, UnicodeDecodeError, ValueError) as e:
        raise ValueError(f"{path}: {e}") from None
    if not isinstance(doc, dict) or not doc:
        raise ValueError(f"{path}: {what} must be a JSON object with at least one field")
    return doc


def _cmd_grant_write(args) -> int:
    from .account import AccountError, write_grant

    name = f"grant {args.grant_cmd}"
    try:
        if args.grant_cmd == "issue":
            body = _grant_file(args.file, "the terms")
        elif args.grant_cmd == "amend":
            body = {"grant_id": args.grant_id, "changes": _grant_file(args.file, "the changes")}
        else:
            body = {"grant_id": args.grant_id}
    except ValueError as e:
        print(f"{name}: {e}", file=sys.stderr)
        return 2
    if getattr(args, "note", None) is not None:
        body["note"] = args.note
    if args.by is not None:
        body["issuer"] = {"principal": args.by, "kind": args.by_kind}
    creds = _creds_or_fail()
    if creds is None:
        return 2
    try:
        res = write_grant(creds, args.grant_cmd, body)
    except AccountError as e:
        print(f"{name}: {e}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"{res.get('grant_id')} version {res.get('version')} {res.get('state')} {res.get('hash')}")
    return 0


def _cmd_grant_check(args) -> int:
    from .authority import AuthorityError, check_grants

    keys = [PublicKey.from_text(k) for k in args.key or []]
    try:
        histories = _read_grant_files(args.grants)
        issuer_keys = [PublicKey.from_text(k) for k in args.issuer_key or []]
    except ValueError as e:
        print(f"grants: {e}", file=sys.stderr)
        return 2
    runs, names, bad = [], [], False
    for r in args.runs:
        d = Path(r)
        ev_file = d / "events.jsonl" if d.is_dir() else d
        events = read_events(ev_file)
        blobs = DirBlobs(ev_file.parent / "blobs")
        res = verify_run(events, keys=keys, payloads=blobs, require_signatures=bool(keys))
        if not res.ok:
            print(f"{r}: run did not verify; not checked", file=sys.stderr)
            bad = True
            continue
        runs.append((events, blobs))
        names.append(r)
    try:
        rep = check_grants(runs, histories, require_tools=args.require or [], issuer_keys=issuer_keys)
    except AuthorityError as e:
        print(str(e), file=sys.stderr)
        return 2
    bad |= any(c.status != "authorized" for c in rep.checks)
    if args.json:
        print(json.dumps({"runs": names, **rep.as_dict()}, indent=2, sort_keys=True))
    else:
        for c in rep.checks:
            print(f"run {c.run_id} seq {c.seq} {c.tool} grant {c.grant_ref or '-'}"
                  f"{' v' + str(c.grant_version) if c.grant_version else ''}: {c.status}"
                  + ("" if not c.reasons else " (" + "; ".join(c.reasons) + ")"))
        if not rep.checks:
            print("no tool call cites a grant or needs one")
    return 1 if bad else 0


def _cmd_reconcile(args) -> int:
    from .outcomes import OutcomeError, finding_json, run_case

    out = Path(args.out) if args.out else None
    if out and args.check and out.resolve() == Path(args.check).resolve():
        print("--out and --check name the same directory; the check would overwrite its own expected"
              " findings. Use different directories.", file=sys.stderr)
        return 2
    if out:
        out.mkdir(parents=True, exist_ok=True)
    bad = 0
    for c in sorted(args.cases):
        try:
            f = run_case(c)
        except (OSError, KeyError, ValueError, OutcomeError) as e:
            print(f"{c}: cannot reconcile: {e}", file=sys.stderr)
            bad += 1
            continue
        text = finding_json(f)
        name = f"{f.case}.json"
        if out:
            (out / name).write_text(text, encoding="utf-8")
        mark = ""
        if args.check:
            exp = Path(args.check) / name
            same = exp.is_file() and exp.read_text(encoding="utf-8") == text
            bad += 0 if same else 1
            mark = "  same as expected" if same else "  DIFFERS from expected"
        print(f"{f.case:<42} {f.status:<12} {f.reason}{mark}")
        if not out and not args.check and len(args.cases) == 1:
            print(text, end="")
    return 1 if bad else 0


def _replay(argv: list[str]) -> int:
    try:
        from kizari_replay.cli import main as replay_main
    except ImportError:
        print(f"kizari replay {_CLOSED} (kizari-replay is not installed)", file=sys.stderr)
        return 2
    return replay_main(argv, prog="kizari replay")


def _import_base_args(p: argparse.ArgumentParser, choices: list[str]) -> None:
    p.add_argument("source", choices=choices)
    p.add_argument("file", nargs="?")
    p.add_argument("--out", default="runs/imported")


_IMPORT_HELP = "import a trace export as unsigned Kizari runs"


def _import_main(argv: list[str]) -> int:
    """`kizari import`, parsed on its own.

    Plugin sources are discovered only here. Only the selected source registers its options,
    once, so one plugin's options (a clash, a required flag) cannot affect another source,
    the built-in sources, or any other command. A plugin whose options fail to register is
    reported and the command stops.
    """
    from .importers import import_sources

    def warn(msg: str) -> None:
        print(f"warning: {msg}", file=sys.stderr)

    sources = import_sources(warn=warn)
    p = argparse.ArgumentParser(
        prog="kizari import", description="Import traces as unsigned Kizari runs. "
        + " ".join(s.description for s in sources.values() if s.description)
        + " Options of a plugin source are shown with `kizari import SOURCE --help`.")
    _import_base_args(p, sorted(sources))
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("source", nargs="?")
    pre.add_argument("--out")
    selected = pre.parse_known_args(argv)[0].source
    src = sources.get(selected) if selected else None
    if src is not None and src.add_arguments is not None:
        try:
            src.add_arguments(p)
        except Exception as e:  # noqa: BLE001 - any failure stops only this source
            print(f"kizari import: source {selected!r} could not register its options ({e})", file=sys.stderr)
            return 2
    args = p.parse_args(argv)
    args.import_sources = sources
    return _cmd_import(args)


def _cmd_customers_key(args) -> int:
    try:
        salt = salt_bytes(None)
        if salt is None:
            print(f"{SALT_ENV} is not set: ids are recorded as they are, with no key to compute", file=sys.stderr)
            return 2
        for raw in args.ids:
            print(customer_key(raw, salt))
    except CustomerError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


def _cmd_customers_sync(args) -> int:
    """Read a CSV list of end customers and send it to the organisation, or preview it."""
    from .customer_list import read_customer_csv

    try:
        salt = salt_bytes(None) if args.hash else None
        if args.hash and salt is None:
            print(f"--hash needs the salt in {SALT_ENV}, the same one your recorders use", file=sys.stderr)
            return 2
        rows = read_customer_csv(Path(args.file).read_text(encoding="utf-8-sig"), salt)
    except (CustomerError, OSError, UnicodeDecodeError) as e:
        print(f"customers sync: {e}", file=sys.stderr)
        return 2
    from .account import AccountError, push_customers

    creds = _creds_or_fail()
    if creds is None:
        return 1
    try:
        out = push_customers(creds, rows, dry_run=args.dry_run)
    except AccountError as e:
        print(str(e), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(out))
    else:
        would = "would " if args.dry_run else ""
        print(f"{len(rows)} rows: {would}add {out['created']}, {would}change {out['updated']},"
              f" {out['unchanged']} unchanged, {len(out['refused'])} refused")
        for r in out["refused"][:20]:
            print(f"  refused {r['id']}: {r['reason']}")
        for n in out.get("not_linked", [])[:20]:
            print(f"  listed {n['id']} without its account {n['account']}: {n['reason']}")
        for k in out["kept"][:20]:
            print(f"  kept the recorded {k['field']} of {k['id']}: {k['kept']}")
        if out.get("cap") is not None:
            print(f"{out['listed']} of {out['cap']} end customers on your plan")
        if args.dry_run:
            print("nothing was changed (dry run)")
    return 1 if out["refused"] else 0


def _since(text: str, now):
    """A day or time (UTC when no zone is given), or a number of days such as 7d."""
    import datetime as dt

    from .langfuse_sync import parse_time

    if text.endswith("d") and text[:-1].isdigit() and int(text[:-1]) <= 3650:
        return now - dt.timedelta(days=int(text[:-1]))
    t = parse_time(text)
    if t is None:
        raise ValueError(f"--since {text!r}: give a date such as 2026-12-01, a time, or a number of days such as 7d")
    return t


def _cmd_sync_langfuse(args) -> int:
    """Send finished Langfuse traces to the organisation this machine is logged in to."""
    import contextlib
    import datetime as dt

    from . import langfuse_sync as ls
    from .account import AccountError, config_dir, push_events, whoami

    now = dt.datetime.now(dt.timezone.utc)
    env = os.environ
    user = args.project or env.get("LANGFUSE_PROJECT_ID") or env.get("LANGFUSE_PUBLIC_KEY")
    secret = env.get("LANGFUSE_SECRET_KEY")
    try:
        since = _since(args.since, now) if args.since else None
        host = ls.check_host(args.host or env.get("LANGFUSE_BASE_URL") or env.get("LANGFUSE_HOST") or "",
                             allow_http=args.allow_http)
    except (ValueError, ls.LangfuseSyncError) as e:
        print(f"sync langfuse: {e}", file=sys.stderr)
        return 2
    if not secret or not user:
        print("sync langfuse: set LANGFUSE_SECRET_KEY, and LANGFUSE_PUBLIC_KEY or LANGFUSE_PROJECT_ID,"
              " from the project's settings in Langfuse", file=sys.stderr)
        return 2
    try:
        creds = _creds_or_fail()
        if creds is None:
            return 1
        tenant_id = str(whoami(creds)["tenant_id"])
        reader = ls.LangfuseReader(host, user, secret)
        project_id = reader.project_id()
        folder = Path(args.state) if args.state else config_dir() / "langfuse-sync"
        path = ls.state_path(folder, creds.url, tenant_id, host, project_id)
        send = None if args.dry_run else (lambda run: push_events(creds, run.events, run.blobs))
        # The progress is read only once the lock is held. A dry run writes nothing and takes no lock.
        with contextlib.nullcontext() if args.dry_run else ls.only_one(path):
            state = ls.SyncState.load(path)
            out = ls.sync(reader, tenant_id=tenant_id, host=host, project_id=project_id, state=state, send=send,
                          now=now, since=since, retry_failed=args.retry_failed,
                          say=lambda m: print(m, file=sys.stderr))
    except ls.SyncRunning as e:
        print(f"sync langfuse: {e}", file=sys.stderr)
        if args.json:
            print(json.dumps({"project_id": project_id, "skipped": "already running"}))
        return 0
    except (ls.LangfuseSyncError, AccountError, OSError) as e:
        print(f"sync langfuse: {e}", file=sys.stderr)
        return 1
    out = {"project_id": project_id, "dry_run": args.dry_run, **out}
    if args.json:
        print(json.dumps(out))
    else:
        would = "would send" if args.dry_run else "sent"
        print(f"{would} {out['sent']} runs, {out['empty']} traces had nothing to record, {out['failed']} failed,"
              f" {out['unconfirmed']} not confirmed by the server and sent again next time,"
              f" {out['waiting']} wait for the next sync. A trace is sent once it has been quiet for 30 minutes")
        if args.dry_run:
            print("nothing was sent (dry run)")
    return 1 if out["failed"] or out["unconfirmed"] else 0


def _cmd_customers_verify(args) -> int:
    """Check an end customer's activity record, and its runs against any evidence bundles given."""
    from .customer_activity import ActivityError, check_activity

    try:
        doc = json.loads(Path(args.record).read_text(encoding="utf-8"))
        res = check_activity(doc, bundles=args.bundle or [],
                             exporter_keys=[PublicKey.from_text(k) for k in args.exporter_key] if args.exporter_key else None,
                             trusted_keys=[PublicKey.from_text(k) for k in args.key] if args.key else None)
    except (ActivityError, OSError, ValueError) as e:
        print(f"customers verify: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(res.to_json(), indent=2))
        return 0 if res.ok else 1
    for pr in res.problems:
        print(f"{pr['run'] or 'record'}: {pr['problem']}: {pr['detail']}")
    for w in res.warnings:
        print(f"note: {w}")
    if not res.ok:
        return 1
    print(f"OK: {res.runs} run{'' if res.runs == 1 else 's'} of {res.customer} from {doc['from']} to {doc['to']} (UTC),"
          " the record matches its hash")
    print(f"hash {res.record_hash}")
    if res.signed:
        print(f"signed by {res.signed_by}, a key you gave")
    if res.rechecked:
        print(f"compared with the evidence: {len(res.rechecked)} of {res.runs} runs")
    if res.not_rechecked:
        print(f"no evidence given for {len(res.not_rechecked)} of {res.runs} runs: {', '.join(res.not_rechecked[:10])}"
              + (" and more" if len(res.not_rechecked) > 10 else ""))
    print("the name, flags, cases and removed runs are as the record keeper stated them")
    print("a run recorded without this end customer's label is not listed, and this file cannot show it")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["replay"]:
        return _replay(argv[1:])
    if argv[:1] == ["sign"]:
        return _delegate("kizari_report.cli", "the report builder (kizari-report)", ["sign", *argv[1:]], "kizari")
    if argv[:1] == ["import"]:
        return _import_main(argv[1:])
    p = argparse.ArgumentParser(prog="kizari")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="verify an evidence bundle, a run directory or an events.jsonl file")
    v.add_argument("run", help="bundle .zip, run directory or events.jsonl")
    v.add_argument("--key", action="append", help="trusted public key, ed25519:<base64url>")
    v.add_argument("--exporter-key", action="append", help="trusted bundle exporter key (bundles only)")
    v.add_argument("--require-signed", action="store_true",
                   help="fail on unsigned third-party runs (bundles only)")
    v.add_argument("--require-exporter-signature", action="store_true",
                   help="fail if the bundle has no exporter signature (bundles only)")
    v.add_argument("--blobs", help="payload blob directory")
    v.add_argument("--head", help="expected head hash")
    v.add_argument("--allow-unsigned", action="store_true", help="treat unsigned events as a warning")
    v.add_argument("--allow-open", action="store_true", help="allow a run without run.end")
    v.add_argument("--anchor", action="append", help="anchor file kept outside the run or bundle")
    v.add_argument("--tsa-roots", action="append", help="PEM file of timestamp roots to trust instead of the pinned ones")
    v.add_argument("--prior", action="append", metavar="BUNDLE",
                   help="earlier bundle, to check when sealed exhibits were first sealed (bundles only)")
    v.add_argument("--json", action="store_true")
    v.set_defaults(func=_cmd_verify)
    an = sub.add_parser("anchor", help="timestamp runs with public RFC 3161 authorities (proof of existence)")
    an.add_argument("runs", nargs="*", help="run directories or events.jsonl files")
    an.add_argument("--bundle", help="anchor every run in this evidence bundle (writes a separate anchor file)")
    an.add_argument("--out", help="write one anchor file here instead of into each run directory")
    an.add_argument("--tsa", action="append", help="authority to use: digicert, sectigo (default: both)")
    an.add_argument("--tsa-url", action="append", metavar="NAME=URL", help="another RFC 3161 authority (used instead of the defaults unless --tsa is given)")
    an.add_argument("--tsa-roots", action="append", help="PEM file of timestamp roots to trust instead of the pinned ones")
    an.set_defaults(func=_cmd_anchor)
    b = sub.add_parser("bundle", help="pack run directories into one evidence bundle")
    b.add_argument("runs", nargs="+", help="run directories (events.jsonl plus blobs/)")
    b.add_argument("--out", required=True, help="bundle file to write (.zip)")
    b.add_argument("--key", action="append", help="public key of a run signing key, ed25519:<base64url>")
    b.add_argument("--case-id")
    b.add_argument("--title")
    b.add_argument("--withhold", action="append", metavar="HASH=REASON",
                   help="leave a payload out on purpose and say why")
    b.add_argument("--sign-key", help="raw Ed25519 seed file used to sign the manifest")
    b.add_argument("--exporter", default="", help="who exported the bundle")
    b.add_argument("--no-anchor", action="store_true",
                   help="do not timestamp the bundle at export (by default every run is anchored with public"
                        " RFC 3161 authorities before the bundle is written)")
    b.add_argument("--tsa", action="append", help="authority to anchor with: digicert, sectigo (default: both)")
    b.add_argument("--tsa-url", action="append", metavar="NAME=URL", help="another RFC 3161 authority")
    b.add_argument("--tsa-roots", action="append", help="PEM file of timestamp roots to trust instead of the pinned ones")
    b.add_argument("--anchor", action="append", help="anchor file to include (anchors/ in each run directory are"
                                                     " included automatically)")
    b.add_argument("--reconcile", action="append", metavar="CASE",
                   help="seal the finding for this reconciliation case file, with its exports as exhibits"
                        " (makes a format 0.2 bundle)")
    b.add_argument("--authority", action="append", metavar="SPEC",
                   help="seal an authority finding for every bundled run under this spec (format 0.2)")
    b.add_argument("--policy", action="append", metavar="CITATION",
                   help="seal which version of a policy was in force at an event: a JSON file with history (path"
                        " of an exported policy history), run_id, event_seq and optionally finding_id (format 0.2)")
    b.add_argument("--grants", action="append", metavar="HISTORY",
                   help="seal a check of every bundled run's calls against the standing grants they cite, with this"
                        " exported grant history as an exhibit (repeatable; rule authority/0.2, format 0.2)")
    b.add_argument("--exhibit", action="append", metavar="ID=PATH",
                   help="seal another file as an exhibit, byte for byte (format 0.2)")
    b.add_argument("--prior", action="append", metavar="BUNDLE",
                   help="earlier bundle: exhibits already sealed there keep their first sealing time")
    b.set_defaults(func=_cmd_bundle)
    # Listed for help only; `kizari import` is parsed by _import_main.
    sub.add_parser("import", help=_IMPORT_HELP, add_help=False)
    kd = sub.add_parser("keyd", help="run the signing sidecar on a Unix socket")
    kd.add_argument("--key-file", required=True)
    kd.add_argument("--socket", required=True)
    kd.set_defaults(func=_cmd_keyd)
    vr = sub.add_parser("verify-report", help="verify a signed report, its PDF and its evidence bundle")
    vr.add_argument("report", help="report.json")
    vr.add_argument("--pdf", help="report.pdf to check against the signature")
    vr.add_argument("--bundle", help="evidence bundle the report is about")
    vr.add_argument("--key", action="append", help="trusted investigator key, ed25519:<base64url>")
    vr.add_argument("--bundle-key", action="append", help="trusted run signing key for the bundle")
    vr.add_argument("--review", help="review.json, the second review; needed for insurer and dispute reports")
    vr.add_argument("--reviewer-key", action="append", help="trusted reviewer key, ed25519:<base64url>")
    vr.add_argument("--anchor", action="append", help="anchor file kept outside the bundle")
    vr.add_argument("--tsa-roots", action="append", help="PEM file of timestamp roots to trust instead of the pinned ones")
    vr.add_argument("--json", action="store_true")
    vr.set_defaults(func=_cmd_verify_report)
    from .report import APPROVE, RETURN, REVIEW_CHECKS

    rv = sub.add_parser("review", help="check a signed report and sign a second review of it into review.json",
                        formatter_class=argparse.RawDescriptionHelpFormatter,
                        epilog="checks to confirm, each with its own --confirm:\n"
                               + "\n".join(f"  {k}: {t}" for k, t in REVIEW_CHECKS.items()))
    rv.add_argument("work", help="folder with report.json, report.pdf and the evidence bundle")
    rv.add_argument("--key", required=True, help="reviewer's raw Ed25519 seed file (mode 0600)")
    rv.add_argument("--reviewer", required=True, help="reviewer's full name")
    rv.add_argument("--investigator-key", action="append", required=True, help="trusted investigator public key")
    rv.add_argument("--bundle", help="evidence bundle (default: case.zip in the folder)")
    rv.add_argument("--bundle-key", action="append", help="trusted run signing key for the bundle")
    rv.add_argument("--decision", required=True, choices=[APPROVE, RETURN])
    rv.add_argument("--confirm", action="append", metavar="CHECK", help="a check you made and answer yes to")
    rv.add_argument("--conflicts", required=True, help="any tie to a party in the case, or none")
    rv.add_argument("--notes-file", help="notes; the reasons when returning. They stay in the signed review")
    rv.add_argument("--reviewed-at", help="override the review time (UTC, for reproducible builds)")
    rv.add_argument("--out", help="folder for review.json (default: the report folder)")
    rv.set_defaults(func=_cmd_review)
    # Replay and report signing are closed; list them only where they are installed.
    if _installed("kizari_replay.cli"):
        sub.add_parser("replay", help="replay a recorded run (kizari-replay)", add_help=False)
    if _installed("kizari_report.cli"):
        sub.add_parser("sign", help="sign a report draft (kizari-report)", add_help=False)
    lg = sub.add_parser("login", help="sign in or sign up in the browser to send runs to hosted Kizari (free plan)")
    lg.add_argument("--url", help="ingest address (default https://api.kizari.us, or KIZARI_INGEST_URL)")
    lg.add_argument("--app-url", help="Workbench address (default https://app.kizari.us, or KIZARI_APP_URL)")
    lg.add_argument("--signing-key", metavar="FILE",
                    help="also register this agent public key file (as printed by `kizari keygen`)")
    lg.add_argument("--label", help="name for this machine's key in the Workbench (default: the host name)")
    lg.add_argument("--no-browser", action="store_true", help="print the link without opening a browser")
    lg.add_argument("--timeout", type=float, default=600.0, help="seconds to wait for approval (default 600)")
    lg.add_argument("--paste", action="store_true", help="paste a key made in the Workbench at a hidden prompt (needs --url)")
    lg.add_argument("--key-stdin", action="store_true", help="read a key made in the Workbench from stdin (needs --url)")
    lg.set_defaults(func=_cmd_login)
    lo = sub.add_parser("logout", help="forget the saved API key")
    lo.set_defaults(func=_cmd_logout)
    wh = sub.add_parser("whoami", help="show which organisation and key are in use")
    wh.add_argument("--json", action="store_true")
    wh.set_defaults(func=_cmd_whoami)
    pu = sub.add_parser("push", help="upload recorded run directories to hosted Kizari")
    pu.add_argument("runs", nargs="+", help="run directories (events.jsonl plus blobs/)")
    pu.set_defaults(func=_cmd_push)
    hm = sub.add_parser("harm", help="apply a harm predicate (JSON) to runs; exit 1 if any run is harmful")
    hm.add_argument("predicate", help="harm predicate JSON file, as saved on a Workbench case")
    hm.add_argument("runs", nargs="+", help="run directories or events.jsonl files")
    hm.add_argument("--json", action="store_true")
    hm.set_defaults(func=_cmd_harm)
    au = sub.add_parser("authority", help="check each recorded action against the grants that allowed it;"
                                          " exit 1 if any is not authorized or undecidable")
    au.add_argument("spec", help="authority spec JSON (which events are actions, grant requests and decisions)")
    au.add_argument("runs", nargs="+", help="run directories or events.jsonl files")
    au.add_argument("--key", action="append", help="public key the run must be signed with (repeatable)")
    au.add_argument("--json", action="store_true")
    au.set_defaults(func=_cmd_authority)
    gr = sub.add_parser("grant", help="check grant histories (kizari-grant/1) and the tool calls that cite them")
    grsub = gr.add_subparsers(dest="grant_cmd", required=True)
    gv = grsub.add_parser("verify", help="check each history's chain of versions; exit 1 on a broken chain or a"
                                         " signature that does not verify")
    gv.add_argument("histories", nargs="+", help="grant history JSON files (or single versions)")
    gv.add_argument("--issuer-key", action="append", help="issuer public key to check signed versions with (repeatable)")
    gv.add_argument("--tsa-roots", action="append", help="PEM file of timestamp roots to trust instead of the pinned ones")
    gv.add_argument("--json", action="store_true")
    gv.set_defaults(func=_cmd_grant)
    gc = grsub.add_parser("check", help="check every tool call against the grant it cites (rule authority/0.2);"
                                        " exit 1 if any is not authorized or undecidable")
    gc.add_argument("runs", nargs="+", help="run directories or events.jsonl files, checked together in time order")
    gc.add_argument("--grants", action="append", help="grant history JSON from the issuer (repeatable); grants the"
                                                      " agent recorded in a run are used for the others")
    gc.add_argument("--require", action="append", metavar="TOOL", help="a call to this tool must cite a grant (repeatable)")
    gc.add_argument("--key", action="append", help="public key the runs must be signed with (repeatable)")
    gc.add_argument("--issuer-key", action="append", help="issuer public key for grants signed by the issuer")
    gc.add_argument("--json", action="store_true")
    gc.set_defaults(func=_cmd_grant_check)
    # Writing grants to the hosted registry with a grant key, from the organisation's own systems.
    for cmd, helptext in (("issue", "issue a grant in the hosted registry from a JSON file of its terms (grant key)"),
                          ("amend", "save changed terms of a grant as its next version (grant key)"),
                          ("revoke", "revoke a grant from now on (grant key)")):
        gw = grsub.add_parser(cmd, help=helptext)
        if cmd != "issue":
            gw.add_argument("grant_id", help="the grant to change")
        if cmd != "revoke":
            gw.add_argument("file", help="JSON object: the terms (issue) or the changed fields (amend); - for stdin")
        if cmd != "issue":
            gw.add_argument("--note", help="why (at most 500 characters for a revocation)")
        gw.add_argument("--by", help="who approved it, as your system knows them (recorded as stated, not verified)")
        gw.add_argument("--by-kind", choices=("human", "system"), default="human", help="with --by (default human)")
        gw.add_argument("--json", action="store_true")
        gw.set_defaults(func=_cmd_grant_write)
    rc = sub.add_parser("reconcile", help="compare recorded claims with independent exports (offline)")
    rc.add_argument("cases", nargs="+", help="case files (JSON) naming the claim, binding, exports and cutoff")
    rc.add_argument("--out", help="write one finding JSON per case into this directory")
    rc.add_argument("--check", help="compare each finding byte for byte with DIR/<case>.json; exit 1 on any difference")
    rc.set_defaults(func=_cmd_reconcile)
    po = sub.add_parser("policy", help="check an exported policy history (versions, hashes, order); push policy files")
    posub = po.add_subparsers(dest="policy_cmd", required=True)
    pv = posub.add_parser("verify", help="recompute every version hash; exit 1 if anything does not match")
    pv.add_argument("history", help="policy history JSON, as exported from the Workbench")
    pv.add_argument("--head", help="hash of the latest version as recorded elsewhere (anchor, report, earlier export)")
    pv.add_argument("--at", help="also name the version in force at this time (ISO 8601 with a time zone)")
    pv.add_argument("--tsa-roots", action="append", help="PEM file of timestamp roots to trust instead of the pinned ones")
    pv.add_argument("--json", action="store_true")
    pv.set_defaults(func=_cmd_policy)
    pc = posub.add_parser("check", help="apply a policy's machine checks to recorded runs; exit 1 if any check matches,"
                                           " 3 if none matched but some check could not be made")
    pc.add_argument("history", help="policy history JSON, as exported from the Workbench")
    pc.add_argument("runs", nargs="+", help="run directories (events.jsonl and blobs)")
    pc.add_argument("--head", help="hash of the latest version as recorded elsewhere")
    pc.add_argument("--group", action="append", help="agent group history JSON, as exported from the Workbench;"
                                                     " needed when a policy's scope names groups (repeat for each)")
    pc.add_argument("--customer", action="append", help="segment history JSON of an end customer, as exported from the"
                                                        " Workbench; needed when a policy's scope names segments"
                                                        " (repeat for the end customer and its account)")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=_cmd_policy_check)
    pm = posub.add_parser("month", help="check a monthly policy record (hash, timestamp, and against policy"
                                         " histories); exit 1 if anything does not match")
    pm.add_argument("record", help="monthly record JSON (kizari-policy-month/1), as downloaded from the Workbench")
    pm.add_argument("--history", action="append", metavar="FILE",
                    help="an exported policy history; its entry in the record is worked out again (repeatable)")
    pm.add_argument("--signer-key", action="append", metavar="KEY",
                    help="the record keeper's published key (ed25519:...); the record must be signed by one given (repeatable)")
    pm.add_argument("--tsa-roots", action="append", help="PEM file of timestamp roots to trust instead of the pinned ones")
    pm.add_argument("--json", action="store_true")
    pm.set_defaults(func=_cmd_policy_month)
    pr = posub.add_parser("prompt", help="check an assisted review of a policy against an agent's prompt (hash, and"
                                          " the quoted passages); no model is called; exit 1 if anything does not match")
    pr.add_argument("review", help="review JSON (kizari-policy-prompt/1)")
    pr.add_argument("--history", metavar="FILE", help="the policy's exported history")
    prs = pr.add_mutually_exclusive_group()
    prs.add_argument("--prompt", metavar="FILE", help="the system prompt that was reviewed, as a text file")
    prs.add_argument("--payload", metavar="FILE", help="the recorded payload the prompt was read from, as stored")
    pr.add_argument("--json", action="store_true")
    pr.set_defaults(func=_cmd_policy_prompt)
    pp = posub.add_parser("push", help="send policy files (kizari-policy JSON) from a repository to the hosted"
                                       " registry with a policy key; each changed file becomes a new version")
    pp.add_argument("paths", nargs="+", help="policy files, or directories searched for *.json")
    pp.add_argument("--root", help="paths are named from here (default: the current directory, the repository root)")
    pp.add_argument("--repo", help="repository, for example acme/policies (default GITHUB_REPOSITORY)")
    pp.add_argument("--commit", help="commit id (default GITHUB_SHA, then git rev-parse HEAD)")
    pp.add_argument("--ref", help="branch or tag (default GITHUB_REF)")
    pp.add_argument("--retire-missing", action="store_true",
                    help="retire policies this repository sent before whose file is no longer sent")
    pp.add_argument("--dry-run", action="store_true", help="check the files and show what would be sent; send nothing")
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=_cmd_policy_push)
    gr = sub.add_parser("groups", help="send agent group files (kizari-group/1 JSON) from a repository")
    grsub = gr.add_subparsers(dest="groups_cmd", required=True)
    gp = grsub.add_parser("push", help="send group files to the hosted registry with a policy key; each changed"
                                       " file becomes a new version of the group its file name names")
    gp.add_argument("paths", nargs="+", help="group files, or directories searched for *.json")
    gp.add_argument("--root", help="paths are named from here (default: the current directory, the repository root)")
    gp.add_argument("--repo", help="repository, for example acme/policies (default GITHUB_REPOSITORY)")
    gp.add_argument("--commit", help="commit id (default GITHUB_SHA, then git rev-parse HEAD)")
    gp.add_argument("--ref", help="branch or tag (default GITHUB_REF)")
    gp.add_argument("--retire-missing", action="store_true",
                    help="retire groups this repository sent before whose file is no longer sent")
    gp.add_argument("--dry-run", action="store_true", help="check the files and show what would be sent; send nothing")
    gp.add_argument("--json", action="store_true")
    gp.set_defaults(func=_cmd_groups_push)
    vl = sub.add_parser("vendor-log", help="read a vendor log (a model vendor's compliance API answers):"
                                           " conversations, tool calls and what the vendor left out")
    vl.add_argument("file", help="vendor log JSON, as kept with a case")
    vl.add_argument("--json", action="store_true")
    vl.add_argument("--full", action="store_true", help="with --json, include every conversation and message")
    vl.set_defaults(func=_cmd_vendor_log)
    aw = sub.add_parser("aws", help="read AWS log files you downloaded: CloudTrail into an outcome export,"
                                    " Bedrock invocation logs into a vendor log (no AWS calls are made)")
    awsub = aw.add_subparsers(dest="aws_cmd", required=True)
    act = awsub.add_parser("cloudtrail", help="CloudTrail log files (S3 delivery or lookup-events JSON) to an"
                                              " outcome export of family cloud.api_call")
    act.add_argument("files", nargs="+", help="log files, gzipped or not, or folders holding them")
    act.add_argument("--tenant", required=True, help="the Kizari organisation id the export is for")
    act.add_argument("--account", required=True, help="the 12 digit AWS account; events for others are left out")
    act.add_argument("--out", required=True, help="write the export to this file")
    act.add_argument("--export-id", help="export id (default: derived from the files' digests)")
    act.add_argument("--exported-at", help="time the files were exported (default: now)")
    act.add_argument("--synthetic", action="store_true", help="mark the export as synthetic test data")
    act.set_defaults(func=_cmd_aws_cloudtrail)
    abr = awsub.add_parser("bedrock", help="Bedrock model invocation log files to a vendor log")
    abr.add_argument("files", nargs="+", help="log files from the invocation log bucket, gzipped or not, or folders")
    abr.add_argument("--tenant", required=True, help="the Kizari organisation id the log is for")
    abr.add_argument("--account", required=True, help="the 12 digit AWS account; records for others are left out")
    abr.add_argument("--from", dest="window_from", required=True, help="start of the window, a time with an offset")
    abr.add_argument("--to", dest="window_to", required=True, help="end of the window (not included)")
    abr.add_argument("--out", required=True, help="write the vendor log to this file")
    abr.add_argument("--log-id", help="log id (default: derived from the files)")
    abr.add_argument("--synthetic", action="store_true", help="mark the log as synthetic test data")
    abr.set_defaults(func=_cmd_aws_bedrock)
    ag = sub.add_parser("agents", help="declare the agents you run, so policies can be written for them by name")
    agsub = ag.add_subparsers(dest="agents_cmd", required=True)
    ad = agsub.add_parser("declare", help="build an agent inventory; printed unless --out or --send is given")
    ad.add_argument("--agent", action="append", help="agent id, exactly as the recorder is given it (repeatable)")
    ad.add_argument("--agent-version", help="version of the agent (default 0)")
    ad.add_argument("--framework", help="what the agent is built on, for example langgraph")
    ad.add_argument("--tool", action="append", help="name of a tool the agent is configured with (repeatable)")
    ad.add_argument("--sign-key", help="file with the Ed25519 seed the agent's runs are signed with")
    ad.add_argument("--out", help="write the inventory to this file")
    ad.add_argument("--send", action="store_true", help="send it to the organisation you are logged in to")
    ad.set_defaults(func=_cmd_agents_declare)
    av = agsub.add_parser("verify", help="check an inventory file; exit 0 only if signed by a key given with --key")
    av.add_argument("inventory")
    av.add_argument("--key", action="append", help="trusted public key, ed25519:<base64url>")
    av.add_argument("--json", action="store_true")
    av.set_defaults(func=_cmd_agents_verify)
    cu = sub.add_parser("customers", help="end customers: print the key an id is recorded under, sync your list,"
                                              " or check an activity record")
    cusub = cu.add_subparsers(dest="customers_cmd", required=True)
    ck = cusub.add_parser("key", help=f"print the key each id is recorded under with the salt in {SALT_ENV}"
                                      " (to search the Workbench for a hashed end customer); offline")
    ck.add_argument("ids", nargs="+", help="the end customer ids, as your own system writes them")
    ck.set_defaults(func=_cmd_customers_key)
    cv = cusub.add_parser("verify", help="check an end customer's activity record offline, and its runs against"
                                         " the evidence bundle")
    cv.add_argument("record", help="the activity record (activity.json)")
    cv.add_argument("--bundle", action="append", help="evidence bundle with the record's runs (repeatable)")
    cv.add_argument("--exporter-key", action="append", metavar="KEY",
                    help="published key of the record keeper, ed25519:<base64url>; the record must be signed by it")
    cv.add_argument("--key", action="append", help="trusted key the runs were signed with, ed25519:<base64url>")
    cv.add_argument("--json", action="store_true")
    cv.set_defaults(func=_cmd_customers_verify)
    cs = cusub.add_parser("sync", help="send your list of end customers (names, references, segments) from a CSV file"
                                       " to your Kizari organisation; needs kizari login")
    cs.add_argument("file", help="CSV with an id column and any of account, kind, name, external_ref, segment,"
                                 " attr:<name>")
    cs.add_argument("--hash", action="store_true",
                    help=f"replace each id and account with its key under the salt in {SALT_ENV}, as the recorder does")
    cs.add_argument("--dry-run", action="store_true", help="show what would change and change nothing")
    cs.add_argument("--json", action="store_true")
    cs.set_defaults(func=_cmd_customers_sync)
    sy = sub.add_parser("sync", help="send runs from another tool to your Kizari organisation; needs kizari login")
    sysub = sy.add_subparsers(dest="sync_cmd", required=True)
    sl = sysub.add_parser("langfuse", help="finished traces of a Langfuse Cloud or self-hosted v4 project, as unsigned"
                                           " runs. Reads LANGFUSE_SECRET_KEY and LANGFUSE_PUBLIC_KEY; run it again,"
                                           " or on a schedule, to send what is new")
    sl.add_argument("--host", help="address of your Langfuse (default LANGFUSE_BASE_URL or LANGFUSE_HOST)")
    sl.add_argument("--project", help="Langfuse project id, instead of LANGFUSE_PUBLIC_KEY")
    sl.add_argument("--since", help="how far back to look: a date, a time or a number of days such as 7d"
                                    " (default 1d on the first sync, then where the last one stopped)")
    sl.add_argument("--dry-run", action="store_true", help="read Langfuse and count, send nothing")
    sl.add_argument("--retry-failed", action="store_true",
                    help="try the traces again that were set aside as failed")
    sl.add_argument("--allow-http", action="store_true",
                    help="accept an http address other than this machine; the key is then sent unencrypted")
    sl.add_argument("--state", metavar="DIR", help="folder for the sync's progress (default: next to the saved login)")
    sl.add_argument("--json", action="store_true")
    sl.set_defaults(func=_cmd_sync_langfuse)
    k = sub.add_parser("keygen", help="write a raw Ed25519 seed for local testing")
    k.add_argument("out")
    k.set_defaults(func=_cmd_keygen)
    args = p.parse_args(argv)
    rc = args.func(args)
    # After packing a bundle or checking one's own recording. Never after checking a bundle:
    # that is what a reviewer of someone else's evidence runs.
    if rc == 0 and (args.func is _cmd_bundle or (args.func is _cmd_verify and not _is_zip(args.run))):
        _signup_hint()
    return rc


if __name__ == "__main__":
    sys.exit(main())
