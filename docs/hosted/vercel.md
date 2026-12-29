# Agents on Vercel

For agents deployed on [Vercel](https://vercel.com) and written in TypeScript. You connect a Vercel project to your Kizari organisation once. The next deployment can then send signed runs, with no key to copy and no signing key to store. It works on every plan, Free included.

If you see no Vercel section under Settings, Integrations in the Workbench, the connection is not open yet. Until it is, use [an API key and your own signing key](sending-runs.md).

## Connect a project

You need to be an owner or admin of the Kizari organisation, and allowed to add integrations in the Vercel team.

1. In the Workbench, open Settings, Integrations and press Connect Vercel. Vercel asks which projects Kizari may use.
2. Vercel opens a Kizari page. Sign in or create an account, and choose the organisation the runs belong to.
3. Pick the projects that run your agents, up to 10 at a time and 25 for an organisation.

Kizari sets two environment variables on each project, for production and preview:

| Variable | What it is |
| --- | --- |
| `KIZARI_INGEST_URL` | The address runs are sent to |
| `KIZARI_API_KEY` | A key that can only send runs. It is stored in Vercel as a sensitive variable |

If a project already has a variable with one of these names, Kizari leaves it as it is and does not connect that project. The variable may belong to a connection you set up by hand, or to another organisation, and running deployments may depend on it. Find out who set it and which environments use it, then choose:

- keep the connection you have, and leave this project out; or
- move to this one: remove only the variables that conflict, connect the project, deploy, and check that a run arrives. Then revoke the old API key in the organisation it belongs to.

## Add the recorder

`@kizari/recorder/vercel` is in version 0.8.0 and later.

```bash
npm install @kizari/recorder @vercel/oidc
```

```ts
import { getVercelOidcToken } from "@vercel/oidc";
import { vercelRecorder } from "@kizari/recorder/vercel";

export const recorder = vercelRecorder({
  agentId: "support-agent",
  token: (audience) => getVercelOidcToken({ audience }),
});

export async function POST(req: Request) {
  return recorder.run({ trigger: "chat" }, async (run) => {
    // your agent
    return Response.json({ ok: true });
  });
}
```

`recorder.run` returns what your function returns, so return the agent's response from inside it.

Deploy the project. Environment variables reach a deployment only when it is made, so one from before the connection cannot send. A run shows in the Workbench once its events have been sent and accepted, which `recorder.run` does before it returns. If they cannot be sent after several tries it throws, although your agent has finished, so decide what your route answers then.

Two things are needed on the Vercel side:

- the function runs on the Node.js runtime, not the Edge runtime;
- the project issues OIDC tokens to its functions. Vercel offers them on every plan: see [its OIDC page](https://vercel.com/docs/oidc).

What you record inside the run is the same as anywhere else: see the [recorder](../typescript/recorder.md) and the [agent frameworks](../typescript/frameworks.md), the Vercel AI SDK among them.

## What a signature shows

Each running copy of your deployment makes its own signing key in memory. Before its first write it sends Kizari the public half, with a short-lived token in which Vercel names the project, the deployment and the environment. Kizari checks Vercel's signature on that token before it accepts the key. The private half is never stored or sent, so Kizari never has it.

- It shows that the events were signed with a key registered to your organisation and were not changed since.
- The registration shows that whoever registered the key held three things at that moment: the project's Kizari API key, a token Vercel issued for that project, and the private half of the key. Kizari records what the token stated. The key is listed under Settings, Signing keys.
- It does not prove where the events were signed or which code signed them. Vercel's token is not tied to the signing key or to one process, so somebody who copied the API key and a token that is still valid could register a key of their own. This is not hardware or remote attestation.
- What Vercel stated is checked by Kizari when the key is registered. Somebody who verifies a run later checks the signatures, not Vercel's token.
- It does not show that what the agent recorded is true.
- The key is in the agent's own process, so other code in that process can use or read it. Where you can run a separate process beside the agent, [`kizari keyd`](../guides/keys.md) keeps the key out of the agent's process, but code that can reach it can still ask it to sign.

A copy that Vercel stops before it has sent its events loses them, as with any recorder that sends over a network.

## On your own machine

When both variables are missing and the code is not on a production or preview deployment, nothing is recorded and one warning says so. With only one of them set, or on a deployment without them, sending fails with an error instead. To record locally, use [`kizari login`](sending-runs.md) or write [runs to files](../quickstart-typescript.md).

## Disconnect

- **One project**: Settings, Integrations, Disconnect beside its name. Its key stops working at once, and Kizari then deletes the two variables in Vercel. If Vercel cannot be reached the page tells you to delete them yourself.
- **Everything**: Disconnect beside the Vercel account, or remove the integration in Vercel. Every key of that connection stops working.
- **In Vercel**: taking a project out of the integration's access, or moving the integration to another team, ends the keys as well.

Runs already recorded stay in your organisation and can still be verified.

## If runs do not appear

| Message | Cause | Fix |
| --- | --- | --- |
| `KIZARI_INGEST_URL and KIZARI_API_KEY are not both set` | The deployment is older than the connection, or the project is not connected | Connect it, then deploy again |
| `this API key does not belong to a connected Vercel project` | The project was disconnected | Connect it again, then deploy |
| `Vercel's token could not be confirmed` | The token was made for another audience, has expired, is not a deployment's token, or could not be checked with Vercel just then | Pass `audience` on as in the example, and ask for the token inside the request. If it was right before, try again |
| `Vercel's token is for another project than this API key` | The variables were copied to another project | Remove them there and connect that project itself |
