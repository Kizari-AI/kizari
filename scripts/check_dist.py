"""Build the release archives and check them the way a user gets them.

    python scripts/check_dist.py build DIST          # wheel, sdist and npm tarball into DIST, from clean sources
    python scripts/check_dist.py inspect DIST        # what is (and is not) inside each archive
    python scripts/check_dist.py python DIST         # install the wheel and the sdist outside the checkout
    python scripts/check_dist.py npm DIST [--kizari BIN]   # install the npm tarball into a fresh project
    python scripts/check_dist.py all DIST            # all of the above

Every install happens in a new temporary directory outside the repository, so nothing can be
imported from the checkout by accident. Nothing is published. Needs Python 3.10+, `build`
(pip install build), Node 20+ and npm.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY, JS = ROOT / "python", ROOT / "js"
WIN = os.name == "nt"

# Never in any archive: build debris, keys, and the test-only timestamp authority (wheel and npm).
FORBIDDEN = re.compile(r"(^|/)(node_modules|__pycache__|\.pytest_cache)/|\.pyc$|\.key$|stale-build-output", re.I)
TEST_ONLY = re.compile(r"kizari_fake_tsa|testing_tsa")


def run(cmd: list[str], cwd: Path | None = None, env: dict | None = None, ok: bool = True) -> str:
    p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, shell=WIN and cmd[0] == "npm")
    if ok and p.returncode != 0:
        sys.exit(f"failed ({p.returncode}): {' '.join(map(str, cmd))}\n{p.stdout}\n{p.stderr}")
    if not ok and p.returncode == 0:
        sys.exit(f"expected failure: {' '.join(map(str, cmd))}\n{p.stdout}")
    return p.stdout


def versions() -> tuple[str, str]:
    m = re.search(r'__version__\s*=\s*"([^"]+)"', (PY / "src" / "kizari" / "_version.py").read_text())
    return m[1], json.loads((JS / "package.json").read_text())["version"]


def files(dist: Path) -> tuple[Path, Path, Path]:
    def one(pattern: str, where: Path) -> Path:
        found = sorted(where.glob(pattern))
        if len(found) != 1:
            sys.exit(f"expected one {pattern} in {where}, found {[f.name for f in found]}")
        return found[0]
    return one("kizari-*.whl", dist / "python"), one("kizari-*.tar.gz", dist / "python"), one("*.tgz", dist / "js")


# ------------------------------------------------------------------ build

def prepare_destination(dist: Path) -> Path:
    """An empty directory for the archives. Never deletes anything: an existing file, or a
    directory that is not empty, is refused."""
    dist = dist.resolve()
    if dist.exists() and (not dist.is_dir() or any(dist.iterdir())):
        sys.exit(f"{dist} exists and is not an empty directory; choose a new one")
    if dist == ROOT or ROOT in dist.parents:
        sys.exit(f"{dist} is inside the checkout; choose a directory outside it")
    (dist / "python").mkdir(parents=True)
    (dist / "js").mkdir(parents=True)
    return dist


def build(dist: Path) -> None:
    pv, jv = versions()
    if pv != jv:
        sys.exit(f"python version {pv} and js version {jv} differ")
    dist = prepare_destination(dist)
    run([sys.executable, "-m", "build", "--outdir", str(dist / "python"), str(PY)])
    run(["npm", "ci", "--no-audit", "--no-fund"], cwd=JS)
    # A stale file in dist/ must not reach the tarball: prepack cleans dist/ before compiling.
    (JS / "dist").mkdir(exist_ok=True)
    (JS / "dist" / "stale-build-output.js").write_text("// stale build output; must not be packed\n")
    run(["npm", "pack", "--pack-destination", str(dist / "js")], cwd=JS)
    print(f"built {', '.join(p.name for p in files(dist))}")


# ------------------------------------------------------------------ inspect

def inspect(dist: Path) -> None:
    whl, sdist, tgz = files(dist)
    pv, jv = versions()
    problems: list[str] = []

    names = zipfile.ZipFile(whl).namelist()
    need = ["kizari/__init__.py", "kizari/py.typed", "kizari/schema/event-0.1.json",
            "kizari/tsa_roots/DigiCert_Trusted_Root_G4.pem", "kizari/tsa_roots/USERTrust_RSA_Certification_Authority.pem",
            f"kizari-{pv}.dist-info/licenses/LICENSE", f"kizari-{pv}.dist-info/licenses/NOTICE"]
    problems += [f"wheel lacks {n}" for n in need if n not in names]
    problems += [f"wheel has {n}" for n in names
                 if FORBIDDEN.search(n) or TEST_ONLY.search(n) or "/tests/" in n or n.startswith("tests/")]
    meta = zipfile.ZipFile(whl).read(f"kizari-{pv}.dist-info/METADATA").decode()
    for line in (f"Version: {pv}", "License-Expression: Apache-2.0", "Project-URL: Source, https://github.com/Kizari-AI/kizari"):
        if line not in meta:
            problems.append(f"wheel METADATA lacks {line!r}")

    with tarfile.open(sdist) as t:
        snames = [m.name.split("/", 1)[1] for m in t.getmembers() if "/" in m.name and m.isfile()]
        bad_links = [m.name for m in t.getmembers() if m.issym() or m.islnk()]
    problems += [f"sdist has link {n}" for n in bad_links]
    for n in ["LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "pyproject.toml", "src/kizari/py.typed",
              "tests/kizari_fake_tsa.py", "tests/fixtures/bundle-0.1.zip", "examples/reconcile/runs/fixture-key.txt"]:
        if n not in snames:
            problems.append(f"sdist lacks {n}")
    problems += [f"sdist has {n}" for n in snames if FORBIDDEN.search(n)]

    with tarfile.open(tgz) as t:
        jnames = [m.name for m in t.getmembers() if m.isfile()]
        pkg = json.load(t.extractfile("package/package.json"))
    if pkg["name"] != "@kizari/recorder" or pkg["version"] != jv:
        problems.append(f"npm package is {pkg['name']}@{pkg['version']}")
    for n in ["package/dist/index.js", "package/dist/index.d.ts", "package/dist/integrations/mcp.js",
              "package/dist/integrations/openai-agents.js", "package/dist/integrations/claude-agent-sdk.js",
              "package/dist/integrations/ai-sdk.js", "package/dist/integrations/langgraph.js",
              "package/dist/integrations/vercel.js",
              "package/dist/integrations/otel.js",
              "package/LICENSE", "package/NOTICE",
              "package/README.md", "package/CHANGELOG.md", "package/package.json"]:
        if n not in jnames:
            problems.append(f"npm tarball lacks {n}")
    for n in jnames:
        if FORBIDDEN.search(n) or TEST_ONLY.search(n) or n.startswith("package/src/") or n.startswith("package/test/") or (
                n.endswith(".ts") and not n.endswith(".d.ts")):
            problems.append(f"npm tarball has {n}")
    for n in jnames:
        if n.startswith("package/dist/") and n.endswith(".js"):
            if not any(m == n[:-3] + ".d.ts" for m in jnames):
                problems.append(f"npm tarball has {n} without declarations")

    if problems:
        sys.exit("archive problems:\n  " + "\n  ".join(problems))
    print(f"inspected: wheel {len(names)} files, sdist {len(snames)} files, npm {len(jnames)} files")


# ------------------------------------------------------------------ install and use

def _venv(where: Path) -> Path:
    venv.EnvBuilder(with_pip=True, clear=True).create(where)
    return where / ("Scripts" if WIN else "bin")


def _readme_quickstart() -> str:
    text = (PY / "README.md").read_text()
    section = text[text.index("## Record a run in five minutes"):]
    m = re.search(r"```python\n(.*?)```", section, re.S)
    return m[1]


# A synthetic report for an insurer, signed with a key that is thrown away. Prints its public half.
ISSUE = """
import json, os
from kizari.bundle import verify_bundle
from kizari.crypto import LocalSigner
from kizari.report import sign_report

signer = LocalSigner.from_seed(os.urandom(32))
bundle_hash = verify_bundle("case.zip").bundle_hash
pdf = b"%PDF-1.4 synthetic placeholder"
report = {"case": {"id": "cs_example", "title": "Synthetic"}, "bundle_hash": bundle_hash, "audience": "insurer", "sections": []}
doc = sign_report(report, pdf_bytes=pdf, bundle_hash=bundle_hash, report_id="KR-EXAMPLE", version=1,
                  issued_at="2026-01-01T00:00:00Z", issuer="Example", investigator="Example Investigator", signer=signer)
open("report.json", "w").write(json.dumps(doc))
open("report.pdf", "wb").write(pdf)
print(signer.public_key.to_text())
"""


def python_smoke(dist: Path) -> Path:
    """Returns the bin directory of a venv with the wheel installed (used by the npm check)."""
    whl, sdist, _ = files(dist)
    pv, _ = versions()
    tmp = Path(tempfile.mkdtemp(prefix="kizari-py-"))
    bin_ = _venv(tmp / "venv")
    py = str(bin_ / "python")
    run([py, "-m", "pip", "install", "-q", "--no-cache-dir", str(whl)])
    if run([py, "-c", "import kizari; print(kizari.__version__)"], cwd=tmp).strip() != pv:
        sys.exit("installed wheel reports a different version")
    where = run([py, "-c", "import kizari, os; print(os.path.dirname(kizari.__file__))"], cwd=tmp).strip()
    if str(ROOT) in where:
        sys.exit(f"kizari imported from the checkout: {where}")

    # The README's first example, exactly as written.
    work = tmp / "quickstart"
    work.mkdir()
    (work / "quickstart.py").write_text(_readme_quickstart())
    k = str(bin_ / "kizari")
    (work / "agent.pub").write_text(run([k, "keygen", "agent.key"], cwd=work))
    key = (work / "agent.pub").read_text().strip()
    run_id = run([py, "quickstart.py"], cwd=work).strip()
    out = run([k, "verify", f"runs/{run_id}", "--key", key], cwd=work)
    if "VERIFIED" not in out or "5 events" not in out:
        sys.exit(f"quickstart run did not verify as expected:\n{out}")
    run([k, "bundle", f"runs/{run_id}", "--key", key, "--no-anchor", "--out", "case.zip"], cwd=work)
    run([k, "verify", "case.zip", "--key", key], cwd=work)

    # A second reviewer signs and a recipient checks, with this wheel alone and nothing sent anywhere.
    (work / "issue.py").write_text(ISSUE)
    inv = run([py, "issue.py"], cwd=work).strip()
    rkey = run([k, "keygen", "reviewer.key"], cwd=work).strip()
    review = [k, "review", ".", "--key", "reviewer.key", "--reviewer", "Example Reviewer", "--investigator-key", inv,
              "--conflicts", "none", "--decision", "approve"]
    check = [k, "verify-report", "report.json", "--pdf", "report.pdf", "--bundle", "case.zip", "--key", inv]
    run(check, cwd=work, ok=False)
    run(review, cwd=work, ok=False)  # no check confirmed
    confirm = [a for c in ("evidence_verifies", "findings_follow", "alternatives_considered", "limits_stated",
                           "no_legal_conclusions", "conflicts_disclosed") for a in ("--confirm", c)]
    run(review + confirm, cwd=work)
    if "VERIFIED report" not in run(check + ["--review", "review.json", "--reviewer-key", rkey], cwd=work):
        sys.exit("a reviewed report did not verify")

    # Closed and private commands are not offered.
    helptext = run([k, "--help"], cwd=work)
    listed = helptext[helptext.index("{") + 1:helptext.index("}")].split(",")
    if "review" not in listed:
        sys.exit("`kizari review` is missing: a second reviewer signs with the open package")
    for name in ("sign", "replay"):
        if name in listed:
            sys.exit(f"`kizari {name}` is listed in the open package")
    run([k, "import", "not-a-source", "x.json"], cwd=work, ok=False)
    run([k, "replay", "l0", "x"], cwd=work, ok=False)

    # The sdist installs on its own too, and its tests pass from the unpacked sdist.
    bin2 = _venv(tmp / "venv-sdist")
    py2 = str(bin2 / "python")
    run([py2, "-m", "pip", "install", "-q", "--no-cache-dir", f"kizari[dev] @ {sdist.as_uri()}"])
    src = tmp / "sdist"
    with tarfile.open(sdist) as t:
        t.extractall(src, filter="data") if sys.version_info >= (3, 12) else t.extractall(src)
    (top,) = list(src.iterdir())
    res = subprocess.run([py2, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", "tests"], cwd=top,
                         capture_output=True, text=True,
                         env={**os.environ, "KIZARI_JS_DIR": str(JS)})
    tail = res.stdout.strip().splitlines()[-1:] or [""]
    skips = [line for line in res.stdout.splitlines() if line.startswith("SKIPPED")]
    if res.returncode != 0:
        sys.exit(f"sdist tests failed:\n{res.stdout[-4000:]}\n{res.stderr[-2000:]}")
    print(f"python: wheel quickstart verified (run {run_id}); sdist tests: {tail[0]}")
    for line in skips:
        print(f"  untested: {line}")
    return bin_


CONSUMER = r"""
import { FileSink, LocalSigner, Recorder, verifyRun, MemorySink } from "@kizari/recorder";
import { recordMcp } from "@kizari/recorder/mcp";
import { KizariTracingProcessor } from "@kizari/recorder/openai-agents";
import { KizariHooks } from "@kizari/recorder/claude-agent-sdk";
import { KizariAiSdk } from "@kizari/recorder/ai-sdk";
import { KizariLangGraph } from "@kizari/recorder/langgraph";
import { KizariSpanProcessor } from "@kizari/recorder/otel";

const recorder = new Recorder({
  agentId: "consumer-check", agentVersion: "0.0.1",
  signer: LocalSigner.fromKeyFile("./agent.key"),
  sink: new FileSink("./runs"),
});
let id;
await recorder.run({ trigger: "check", subject: "synthetic-1" }, async (run) => {
  id = run.runId;
  run.snapshotConfig({ model: "example-model", tools: ["orders.lookup"] });
  await run.recordTool("orders.lookup", { order: "A-1001" }, () => ({ status: "delivered" }));
  // The framework integrations load from their subpaths and write into the same verified run.
  const mcp = recordMcp({ callTool: async () => ({ content: [{ type: "text", text: "ok" }] }) }, { server: "synthetic" });
  await mcp.callTool({ name: "orders.refund", arguments: { order: "A-1001", amount: "5.00" } });
  await new KizariHooks().preToolUse({ tool_name: "orders.lookup", tool_input: {}, tool_use_id: "t1" }, "t1", {});
  if (typeof new KizariTracingProcessor().onSpanEnd !== "function") process.exit(1);
  const ai = new KizariAiSdk().callbacks();
  ai.onToolExecutionStart({ callId: "m1", toolCall: { toolCallId: "t2", toolName: "orders.lookup", input: {} } });
  ai.onToolExecutionEnd({ callId: "m1", toolExecutionMs: 1, toolCall: { toolCallId: "t2", toolName: "orders.lookup" },
    toolOutput: { type: "tool-result", output: { status: "delivered" } } });
  const lg = new KizariLangGraph().handler();
  lg.handleToolStart({}, '{"order":"A-1001"}', "lc-run-1", undefined, [], { langgraph_node: "tools" }, "orders.lookup", "t3");
  lg.handleToolEnd({ status: "delivered" }, "lc-run-1");
  new KizariSpanProcessor().onEnd({
    name: "execute_tool orders.lookup", spanContext: () => ({ traceId: "0".repeat(31) + "1", spanId: "0".repeat(15) + "1" }),
    startTime: [1765706400, 0], endTime: [1765706400, 5000000], status: { code: 0 },
    attributes: { "gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": "orders.lookup",
      "gen_ai.tool.call.arguments": '{"order":"A-1001"}', "gen_ai.tool.call.result": '{"status":"delivered"}' },
  });
});
const signer = LocalSigner.fromKeyFile("./agent.key");
const mem = new MemorySink();
const r2 = new Recorder({ agentId: "consumer-check", signer, sink: mem });
await r2.run({ trigger: "check" }, (run) => { run.record("x.step", { n: 1 }); });
const [events] = [...mem.runs.values()];
const res = verifyRun(events, { keys: [signer.publicKey], payloads: mem.blobs });
if (!res.ok) { console.error(JSON.stringify(res)); process.exit(1); }
console.log(id);
"""

CONSUMER_TS = r"""
import { Recorder, LocalSigner, type Sink } from "@kizari/recorder";
import { recordMcp, type McpClientLike } from "@kizari/recorder/mcp";
import { approve, KizariTracingProcessor } from "@kizari/recorder/openai-agents";
import { KizariHooks } from "@kizari/recorder/claude-agent-sdk";
import { KizariAiSdk } from "@kizari/recorder/ai-sdk";
import { KizariLangGraph } from "@kizari/recorder/langgraph";
import { KizariSpanProcessor, type OtelSpanLike } from "@kizari/recorder/otel";
export const otel = (span: OtelSpanLike) => new KizariSpanProcessor({ models: false }).onEnd(span);
export const integrations = (c: McpClientLike) => [recordMcp(c), new KizariTracingProcessor(), new KizariHooks().hooks(), approve,
  new KizariAiSdk().callbacks(), new KizariLangGraph().handler()];
const s: Sink | undefined = undefined;
export const make = (k: string) => new Recorder({ agentId: "typed", signer: LocalSigner.fromKeyFile(k), sink: s! });
"""


def npm_smoke(dist: Path, kizari_bin: Path | None) -> None:
    _, _, tgz = files(dist)
    if kizari_bin is None:
        kizari_bin = python_smoke(dist)
    k = str(kizari_bin / "kizari")
    tmp = Path(tempfile.mkdtemp(prefix="kizari-js-"))
    run(["npm", "init", "-y"], cwd=tmp)
    pkg = json.loads((tmp / "package.json").read_text())
    pkg["type"] = "module"
    (tmp / "package.json").write_text(json.dumps(pkg, indent=2))
    run(["npm", "install", "--no-audit", "--no-fund", str(tgz)], cwd=tmp)
    (tmp / "agent.pub").write_text(run([k, "keygen", "agent.key"], cwd=tmp))
    key = (tmp / "agent.pub").read_text().strip()
    (tmp / "consumer.mjs").write_text(CONSUMER)
    run_id = run(["node", "consumer.mjs"], cwd=tmp).strip().splitlines()[-1]
    out = run([k, "verify", f"runs/{run_id}", "--key", key], cwd=tmp)
    if "VERIFIED" not in out:
        sys.exit(f"run from the npm package did not verify:\n{out}")
    # The declarations resolve for a TypeScript consumer (only where typescript can be installed).
    if os.environ.get("KIZARI_CHECK_TYPES", "1") == "1":
        run(["npm", "install", "--no-audit", "--no-fund", "typescript@5", "@types/node@24"], cwd=tmp)
        (tmp / "typed.ts").write_text(CONSUMER_TS)
        (tmp / "tsconfig.json").write_text(json.dumps({"compilerOptions": {
            "module": "NodeNext", "moduleResolution": "NodeNext", "target": "ES2022", "strict": True,
            "noEmit": True, "types": ["node"]}, "files": ["typed.ts"]}))
        run(["npx", "--no-install", "tsc", "-p", "tsconfig.json"], cwd=tmp)
    node = run(["node", "--version"]).strip()
    print(f"npm: @kizari/recorder installed from {tgz.name} on Node {node}; signed run {run_id} verified by kizari")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("cmd", choices=["build", "inspect", "python", "npm", "all"])
    p.add_argument("dist", type=Path)
    p.add_argument("--kizari", type=Path, help="npm: bin directory with an installed `kizari` to verify with")
    a = p.parse_args()
    dist = a.dist.resolve()
    if a.cmd in ("build", "all"):
        build(dist)
    if a.cmd in ("inspect", "all"):
        inspect(dist)
    bin_ = None
    if a.cmd in ("python", "all"):
        bin_ = python_smoke(dist)
    if a.cmd in ("npm", "all"):
        npm_smoke(dist, a.kizari or bin_)


if __name__ == "__main__":
    main()
