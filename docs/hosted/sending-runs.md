# Sending runs to hosted Kizari

There are four ways to get runs into your organisation. They use the same kind of API key and the same ingest address, `https://api.kizari.us`.

| Way | When |
| --- | --- |
| `kizari login` then `kizari push runs/<run_id>` | Trying it out, or uploading runs recorded to files |
| `HttpSink` with a saved login (Python) | A developer machine |
| `HttpSink` with `KIZARI_API_KEY` and `KIZARI_INGEST_URL` | Servers, containers and CI. Python and TypeScript |
| [The Vercel connection](vercel.md) | Agents deployed on Vercel. TypeScript, no key to copy or store |

Before the first signed run arrives, the agent's public signing key must be registered to the organisation. Hosted Kizari rejects signed events from keys it does not know. With the Vercel connection the recorder registers its own key.

## From a terminal: login and push

```bash
python -m pip install "kizari>=0.4.0"   # what each release adds is listed under Configuration
kizari login --signing-key agent.pub    # opens the browser: sign in or sign up, pick or name your organisation, approve
kizari whoami                           # organisation, key prefix and role
kizari push runs/<run_id>               # upload runs recorded to files (safe to repeat)
kizari logout
```

### How `kizari login` works

- The CLI makes the API key on your machine and saves it to `~/.config/kizari/credentials.json` (mode 0600) once it is approved. The link it opens carries only the key's SHA-256, its first characters for display, a name for the machine (your host name unless you pass `--label`) and, with `--signing-key`, the agent's public key. The key itself is never sent to the browser or shown on the page.
- The terminal and the approval page show the same short code. With `--signing-key`, both also show that key's id. Approve only a login you started yourself.
- Only an owner or admin of an organisation can approve.
- The key is **send only**: it can send runs to that organisation and ask who it is (`kizari whoami`). It can read nothing, not even the runs it sent.
- `--signing-key agent.pub` registers the agent's public signing key in the same step. A key that was revoked for the organisation is refused and nothing is saved: make a new one with `kizari keygen`.
- `--no-browser` only prints the link, for a machine without a browser. Open it anywhere you are signed in.

## From a server or container: an API key in the environment

1. In the Workbench, open Settings, Signing keys and register the contents of `agent.pub`.
2. Open Settings, API keys and create a key with the role Ingest. Copy it once; it is not shown again.
3. Give it to the agent as secrets:

```bash
KIZARI_API_KEY=<the key>
KIZARI_INGEST_URL=https://api.kizari.us
```

4. Use the HTTP sink:

=== "Python"

    ```python
    kizari.init(
        "refund-agent", agent_version=VERSION,
        signer=load_key_file(KEY_FILE),
        sink=kizari.HttpSink(),                 # reads the two environment variables
        spill_dir="/var/lib/kizari/spill",      # batches land here if the network is down
    )
    ```

=== "TypeScript"

    ```ts
    import { HttpSink, LocalSigner, Recorder } from "@kizari/recorder";

    const recorder = new Recorder({
      agentId: "refund-agent",
      agentVersion: VERSION,
      signer: LocalSigner.fromKeyFile(KEY_FILE),
      sink: new HttpSink(),                     // reads the two environment variables
    });
    ```

In Python, the environment variables take precedence over a saved login. The TypeScript sink reads only the environment variables or its constructor arguments.

To use a key made in the Workbench with the CLI, for example in CI:

```bash
echo "$KIZARI_API_KEY" | kizari login --key-stdin --url https://api.kizari.us
```

### Kinds of key

| Key | Made by | Can do |
| --- | --- | --- |
| Send only | `kizari login` | Send runs, `whoami`. No reads at all |
| Ingest key | Settings, API keys | Send runs, and read the summary and event envelopes (types, times, actors and hashes, never payloads) of a run whose id it knows. Send your list of end customers, and erase what you sent about one of them |
| Investigator key | Settings, API keys, role Investigator (owners only) | Read the summary and event envelopes of a run whose id it knows. It cannot send runs |
| Policy key | Settings, API keys, role Policy | Write policy versions with `kizari policy push`, `whoami`. Nothing else |
| Grant key | Settings, API keys, role Grant | Issue, amend and revoke grants of authority with `kizari grant issue`, `amend` and `revoke`, `whoami`. Nothing else |

Give each system the key for its own job. Revoke any of them under Settings, API keys.

## What happens when a batch arrives

Ingest checks every batch before storing it:

- each envelope is well formed;
- each payload hashes to the value its event names;
- each event continues the stored chain for its run (`seq` and `prev_hash`);
- each signed event carries a registered key and a valid signature;
- a run does not mix signed and unsigned events.

A batch that fails is rejected whole with an error code. The recorder retries, then spills to `spill_dir`. Sending the same events again is safe: they are counted as duplicates. Error codes are listed on the [HTTP API](http-api.md) page.

## If runs do not appear

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `unknown_key` | The agent's public key is not registered to this organisation | Register `agent.pub` under Settings, Signing keys |
| `invalid api key` (401) | Wrong or revoked key, or a key for another deployment | Create a new key, check `KIZARI_INGEST_URL` |
| `not_accepted` (409) with a send only key | The run id already exists with different content, or the batch does not start where the stored run ends | Send the run again from its first event with the same content, or record a new run |
| `plan_limit` (429) | The Free plan's 5,000 runs for this month are used up | Wait for the first of the month (UTC) or move to a bigger plan. Runs already started can still finish |
| Nothing sent, no error | The process exited before the background flush | Call `flush()` before exit |
| `RuntimeError: no Kizari API key` | `HttpSink()` found no saved login and no environment variables | Run `kizari login` or set `KIZARI_API_KEY` |

The hint that mentions `kizari login` after `kizari bundle` or `kizari verify` appears only in an interactive terminal when no login is saved. It makes no network call. `KIZARI_NO_HINTS=1` turns it off.
