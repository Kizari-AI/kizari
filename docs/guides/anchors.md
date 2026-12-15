# Anchors: when a record existed

An anchor proves a run existed at a given time, even against Kizari. It puts the current head hash of each run (which commits to every earlier event) into a Merkle tree, hashed as in RFC 9162, and has the root timestamped by public RFC 3161 authorities: DigiCert and Sectigo by default, both asked, one is enough. A short proof then places one run in the tree. The hosted evidence store anchors every run with new events once an hour; for local runs:

```
kizari anchor runs/<run_a> runs/<run_b>           # writes runs/<run>/anchors/<anchor_id>.json
kizari bundle runs/<run_a> runs/<run_b> --out case.zip ...   # anchors at export, plus any in the run folders
kizari anchor --bundle case.zip                   # for an existing bundle: a separate case.<anchor_id>.anchor.json
kizari verify case.zip --anchor case.<anchor_id>.anchor.json
```

`kizari verify` checks every anchor offline: the authority's signature on the token, its certificate chain to a public root pinned in this package (`tsa_roots/`: DigiCert Trusted Root G4 and USERTrust RSA), the Merkle proof, and that the anchored event still has the anchored hash. It prints, per run, when the run existed by and which events that covers. Events recorded after the last anchor are reported as resting on the exporter's clock. Format: `kizari-anchor/0.1`, described in `kizari/anchor.py`.

`kizari bundle` anchors every run at export by default, before the bundle is written, and puts the anchor inside the bundle. If no authority answers, no bundle is written; `--no-anchor` exports without one (offline work, tests). Anchor as close to the incident as you can: an anchor proves the record existed by its time, not that it was unchanged before then. `kizari verify-report` warns when the evidence was anchored after the report was signed, and a report draft names in Limits any run anchored more than an hour after it ended.

## Using other timestamp authorities

`--tsa digicert` or `--tsa sectigo` picks one of the defaults. `--tsa-url NAME=URL` adds another RFC 3161 authority, and `--tsa-roots FILE` gives the PEM roots to trust for it on `kizari anchor`, `kizari bundle` and `kizari verify`.
