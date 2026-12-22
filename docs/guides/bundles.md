# Evidence bundles

A bundle is one zip file per case: every run's events, the payloads, the public keys, a manifest with the SHA-256 of every file, and the version of the verifier that made it. The bundle hash is the SHA-256 of `manifest.json`, so one hash pins down the whole bundle. The evidence store can sign the manifest with its export key.

## Make a bundle

```bash
kizari bundle runs/<run_a> runs/<run_b> --out case.zip --key ed25519:... --case-id cs_1 --title "Refund incident"
```

| Flag | Meaning |
| --- | --- |
| `--out` | The bundle file to write. Required |
| `--key` | Public key of a run signing key. Repeatable |
| `--case-id`, `--title` | Labels stored in the manifest |
| `--no-anchor` | Do not contact timestamp authorities. For offline work and tests |
| `--sign-key`, `--exporter` | Sign the manifest with an exporter key, and say who exported |
| `--withhold HASH=REASON` | Leave a payload out on purpose (for example under a privilege claim). It is listed in the manifest with the reason |
| `--reconcile`, `--authority`, `--policy`, `--grants`, `--exhibit`, `--prior` | Seal findings and exhibits, see below |

By default `kizari bundle` anchors every run at export. If no authority answers, no bundle is written. See [Anchors](anchors.md).

## Check a bundle

Anyone can check a bundle with the open package alone, offline, without trusting Kizari:

```
pip install kizari
kizari verify case.zip --key ed25519:<customer agent key> --exporter-key ed25519:<Kizari export key>
```

The verifier rejects any changed, missing, extra or swapped file, any edited or dropped event, a manifest that disagrees with its runs, and hostile archives (path tricks, zip bombs). If you leave out `--key`, signatures are checked against the keys inside the bundle and the result says so. Compare the key ids it prints with the ones the key owner published. Payloads left out on purpose (for example under a privilege claim) are listed in the manifest with a reason and show as warnings. A bundle without anchors is reported as not anchored.

## Sealing findings and exhibits (format 0.2)

A bundle can also carry what an investigator concluded and the outside evidence it rests on, so a reviewer can repeat the check from the bundle alone:

```
kizari bundle runs/refund-b2210 --key ed25519:<agent key> \
  --reconcile cases/refund-03-failed.json --authority refund-spec.json \
  --prior earlier-case.zip --out case.zip
kizari verify case.zip --key ed25519:<agent key> --prior earlier-case.zip
```

* **Exhibits** are imported files, such as a processor export, kept byte for byte under `exhibits/<sha256>`. Each records when it was first sealed. With `--prior`, an exhibit that an earlier bundle already sealed keeps that earlier time and names that bundle, and `kizari verify --prior` checks it. Without the earlier bundle the history shows as unchecked. An exhibit first sealed in a bundle must carry that bundle's creation time, and with `--prior` the verifier looks up the earliest seal of the same bytes in every earlier bundle, so a re-export cannot restart the clock. An earlier bundle only counts once it verifies itself. Sealing times come from the exporter's clock: anchors cover runs, not exhibits.
* **Scope.** A reconciliation finding only seals exports that hold nothing but the claim's tenant and account. An export with another tenant's or account's records, or a mixed one, is refused, because the bundle would hand those records to the reviewer.
* **Findings** are reconciliation results, authority results, policy citations (see [Policies](policies.md)) or grant checks (see [Agent authority](authority.md#sealing-grant-checks-in-a-bundle)) stored with the exact input they came from, under `findings/<id>.json`. The input refers only to runs and exhibits in the same bundle. The verifier recomputes every finding and fails the bundle if the sealed result differs, if a finding refers to something outside the bundle, or if its run does not verify.
* A signed report can cite findings in `report.sealed_findings` as `{"finding_id", "sha256", "review"}`. `kizari verify-report --bundle` checks that each cited finding is in the bundle, unchanged and recomputable. The investigator's review is covered by the report signature. A correction is a new bundle and a new report version that supersedes the old one, and each version still verifies against its own bundle.

A bundle that seals nothing is still written as format 0.1, exactly as before, and 0.1 bundles keep verifying. A forger who rebuilds a whole consistent bundle gets a different bundle hash, so the cited report and the exporter signature stop matching. Recomputation catches edits that do not go that far.
