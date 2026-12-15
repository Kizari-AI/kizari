# Quick start (Python)

This records a made-up support agent with one tool, verifies the run, packs it into an evidence bundle and verifies the bundle. Everything happens on your machine. You need Python 3.10 or later and nothing else.

## 1. Install and make a key

```bash
pip install kizari
kizari keygen agent.key > agent.pub
```

`agent.key` is the private signing seed, written with mode 0600. Keep it out of version control. `agent.pub` holds the public key (`ed25519:...`) that verifiers use.

## 2. Record a run

Save this as `quickstart.py`:

```python
import kizari
from kizari.keyd import load_key_file

kizari.init(
    "support-agent", agent_version="0.1.0",
    signer=load_key_file("agent.key"),   # raw Ed25519 seed from `kizari keygen`
    sink=kizari.FileSink("runs"),        # writes runs/<run_id>/events.jsonl and blobs/
)

@kizari.record_tool
def lookup_order(order_id: str) -> dict:
    # A made-up tool. Your agent's real tools are recorded the same way.
    return {"order_id": order_id, "status": "delivered", "delivered_days_ago": 12}

with kizari.run(trigger="support_ticket", subject="ticket:1001") as run:
    run.snapshot_config(model="example-model", permissions=["orders:read"])
    lookup_order("A-1001")

kizari.get_recorder().flush()
print(run.run_id)
```

## 3. Verify it, bundle it, verify the bundle

```bash
RUN=$(python quickstart.py)
kizari verify runs/$RUN --key "$(cat agent.pub)"
kizari bundle runs/$RUN --key "$(cat agent.pub)" --no-anchor --out case.zip
kizari verify case.zip --key "$(cat agent.pub)"
```

The run has five events: `run.start`, `config.snapshot`, `tool.call`, `tool.result` and `run.end`. Each is hashed, chained to the one before it and signed.

`--no-anchor` keeps the bundle step offline. Without it, `kizari bundle` asks public timestamp authorities to anchor every run before the bundle is written. See [Anchors](guides/anchors.md).

## 4. Try to tamper with it

Open `runs/<run_id>/events.jsonl`, change any character inside one event and run `kizari verify` again. It fails and names the event. That is the point of the record.

## 5. Optional: see the run in the Workbench

With a free account, the run becomes a timeline your team can open and review.

```bash
kizari login --signing-key agent.pub   # opens the browser: sign in or sign up, approve
kizari push runs/$RUN
```

See [Sending runs](hosted/sending-runs.md) for how the login works and what the key can do.

## Next

- Record real model calls: [Python recorder](python/recorder.md).
- Add Kizari to an existing agent: [Integration guide](integrate.md).
- Using a framework: [Agent frameworks](python/frameworks.md).
