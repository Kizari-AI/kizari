# Signing keys

The recorder signs every event with an Ed25519 key. Verifiers check signatures against the matching public key. How much a signature is worth depends on who could have used the private key.

## Make a key

```bash
kizari keygen agent.key > agent.pub
```

- `agent.key` holds the raw 32 byte seed, written with mode 0600. The recorders refuse a key file that group or others can read.
- `agent.pub` holds the public key as text: `ed25519:<base64url>`.

`kizari keygen` is meant for local testing and simple deployments. Any raw 32 byte Ed25519 seed works, so you can generate keys in your own key management system.

## Use the key in the agent process

=== "Python"

    ```python
    from kizari.keyd import load_key_file
    kizari.init("refund-bot", signer=load_key_file("agent.key"), ...)
    ```

=== "TypeScript"

    ```ts
    import { LocalSigner } from "@kizari/recorder";
    new Recorder({ agentId: "refund-bot", signer: LocalSigner.fromKeyFile("./agent.key"), ... });
    ```

This is the simplest setup. Its weakness: code running in the agent process can read the key, so a compromised agent could sign a false history.

## Keep the key away from the agent: the signing sidecar

Run `kizari keyd` as a different OS user. It holds the key and signs over a Unix socket.

```bash
sudo -u kizari kizari keyd --key-file /etc/kizari/agent.key --socket /run/kizari/sign.sock
```

=== "Python"

    ```python
    from kizari.keyd import SocketSigner
    kizari.init("refund-bot", signer=SocketSigner("/run/kizari/sign.sock"), ...)
    ```

=== "TypeScript"

    ```ts
    import { SocketSigner } from "@kizari/recorder";
    const signer = await SocketSigner.connect("/run/kizari/sign.sock");
    ```

Signing happens off the agent's critical path, because an event's hash excludes its signature: the chain is built first and signatures are added on the background thread.

In containers, run keyd in a sidecar container that shares only the socket's directory with the agent container, and mount the key only into the sidecar.

## Publish the public key

A reviewer should check signatures against a key you announced before the dispute, not one found inside the evidence. Publish `agent.pub` somewhere you control (your documentation, a security page, a contract annex), and register it in the Workbench under Settings, Signing keys if you use hosted Kizari.

## Rotation and revocation

- Use one key per agent and environment.
- To rotate, create a new key, register its public key, deploy it, and keep the old public key published: old runs still verify against it.
- If a private key leaks, revoke it in the Workbench. Hosted Kizari then refuses new events signed with it. Runs signed before the leak keep their value only as far as [anchors](anchors.md) prove they existed before it.

## Unsigned runs

Without a signer, runs are recorded unsigned. The chain still detects changes made after recording, and `kizari verify` needs `--allow-unsigned`. Imported runs are always unsigned.
