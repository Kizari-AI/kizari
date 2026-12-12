"""Synthetic evidence for the clean-machine checks, made and checked with the open package only.

    python scripts/clean_machine.py make OUT      # on the build machine
    python scripts/clean_machine.py check OUT     # on each clean machine, with only `kizari` installed
    python scripts/clean_machine.py check OUT --anchor   # also anchor with the public timestamp authorities

`make` packs the synthetic example run (signed with a disposable fixture key) into a format 0.1
bundle and a format 0.2 bundle with sealed reconciliation findings, and signs a synthetic report
over placeholder PDF bytes with a throwaway investigator key that is discarded afterwards. No
customer data and no Kizari service is involved.

`make` refuses an OUT that exists and is not empty. `check` reads OUT and writes its forged
copies to a new temporary directory, so it never changes or removes anything in OUT.

`check` expects every genuine artefact to verify and every forged one to fail.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "python" / "examples" / "reconcile"
FIXTURES = ROOT / "python" / "tests" / "fixtures"


def kizari(*args: str, ok: bool = True) -> subprocess.CompletedProcess:
    p = subprocess.run([sys.executable, "-m", "kizari.cli", *args], capture_output=True, text=True)
    if ok and p.returncode != 0:
        sys.exit(f"expected success: kizari {' '.join(args)}\n{p.stdout}{p.stderr}")
    if not ok and p.returncode == 0:
        sys.exit(f"expected failure: kizari {' '.join(args)}\n{p.stdout}")
    return p


def make(out: Path) -> None:
    from kizari.crypto import LocalSigner
    from kizari.report import sign_report

    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        sys.exit(f"{out} exists and is not an empty directory; choose a new one")
    out.mkdir(parents=True, exist_ok=True)
    key = (EXAMPLES / "runs" / "fixture-key.txt").read_text().strip()
    (out / "agent.pub").write_text(key + "\n")
    run = str(EXAMPLES / "runs" / "refund-b2210")
    kizari("bundle", run, "--key", key, "--no-anchor", "--out", str(out / "case.zip"))
    kizari("bundle", run, "--key", key, "--no-anchor",
           "--reconcile", str(EXAMPLES / "cases" / "refund-01-success.json"),
           "--reconcile", str(EXAMPLES / "cases" / "refund-03-failed.json"),
           "--out", str(out / "sealed.zip"))
    bundle_hash = json.loads(kizari("verify", str(out / "case.zip"), "--key", key, "--json").stdout)["bundle_hash"]

    signer = LocalSigner.from_seed(os.urandom(32))  # throwaway; never written to disk
    pdf = b"%PDF-1.4\n% synthetic placeholder for the clean-machine check\n%%EOF\n"
    report = {"title": "Synthetic clean-machine report", "bundle_hash": bundle_hash,
              "summary": "Synthetic data only. Checks that report verification works on a clean machine."}
    doc = sign_report(report, pdf_bytes=pdf, bundle_hash=bundle_hash, report_id="KR-SYNTHETIC-1", version=1,
                      issued_at="2026-12-12T00:00:00Z", issuer="synthetic", investigator="synthetic",
                      signer=signer)
    (out / "report.json").write_text(json.dumps(doc, indent=1, sort_keys=True))
    (out / "report.pdf").write_bytes(pdf)
    (out / "investigator.pub").write_text(signer.public_key.to_text() + "\n")
    print(f"wrote synthetic evidence to {out}")


def _rewrite_zip(src: Path, dst: Path, edit) -> None:
    with zipfile.ZipFile(src) as z:
        files = {n: z.read(n) for n in z.namelist()}
    edit(files)
    with zipfile.ZipFile(dst, "w") as z:
        for n in sorted(files):
            z.writestr(n, files[n])


def check(out: Path, anchor: bool) -> None:
    from kizari.canonical import canonical_bytes, sha256_hex

    key = (out / "agent.pub").read_text().strip()
    inv = (out / "investigator.pub").read_text().strip()
    # Forged copies go to a fresh directory of our own; nothing in OUT is changed or removed.
    work = Path(tempfile.mkdtemp(prefix="kizari-clean-machine-"))

    kizari("verify", str(out / "case.zip"), "--key", key)

    def flip_blob(files):
        name = next(n for n in sorted(files) if n.startswith("blobs/"))
        data = files[name]
        files[name] = data[:-1] + bytes([data[-1] ^ 1])

    _rewrite_zip(out / "case.zip", work / "tampered.zip", flip_blob)
    kizari("verify", str(work / "tampered.zip"), "--key", key, ok=False)

    kizari("verify", str(FIXTURES / "bundle-0.1.zip"), "--key", key)

    kizari("verify", str(out / "sealed.zip"), "--key", key)

    def forge_finding(files):
        manifest = json.loads(files.pop("manifest.json"))
        name = "findings/refund-03-failed.json"
        doc = json.loads(files[name])
        doc["result"]["status"] = "confirmed"
        files[name] = canonical_bytes(doc)
        for f in manifest["findings"]:
            if f["finding_id"] == "refund-03-failed":
                f["status"], f["sha256"] = "confirmed", sha256_hex(files[name])
        manifest["files"] = {n: sha256_hex(d) for n, d in sorted(files.items())}
        files["manifest.json"] = canonical_bytes(manifest)

    _rewrite_zip(out / "sealed.zip", work / "forged.zip", forge_finding)
    kizari("verify", str(work / "forged.zip"), "--key", key, ok=False)

    kizari("verify-report", str(out / "report.json"), "--pdf", str(out / "report.pdf"),
           "--bundle", str(out / "case.zip"), "--key", inv, "--bundle-key", key)
    changed = work / "changed.pdf"
    changed.write_bytes((out / "report.pdf").read_bytes() + b"x")
    kizari("verify-report", str(out / "report.json"), "--pdf", str(changed), "--key", inv, ok=False)

    if anchor:
        shutil.copy(out / "case.zip", work / "anchored.zip")
        kizari("anchor", "--bundle", str(work / "anchored.zip"), "--out", str(work / "case.anchor.json"))
        res = json.loads(kizari("verify", str(work / "anchored.zip"), "--key", key,
                                "--anchor", str(work / "case.anchor.json"), "--json").stdout)
        if not (res["ok"] and res["anchored"]):
            sys.exit("anchored bundle did not verify as anchored")
    print("clean-machine checks passed" + (" (with anchors)" if anchor else " (anchors not tested)"))


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["make", "check"])
    p.add_argument("out", type=Path)
    p.add_argument("--anchor", action="store_true", help="check: also anchor with the public authorities (network)")
    a = p.parse_args()
    if a.cmd == "make":
        make(a.out)
    else:
        check(a.out, a.anchor)


if __name__ == "__main__":
    main()
