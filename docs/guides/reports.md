# Investigation reports

A Kizari report comes as `report.pdf` and `report.json`. One Ed25519 signature by the investigator binds the report content, the exact PDF bytes and the hash of the evidence bundle the report is about. Check all three:

```
kizari verify-report report.json --pdf report.pdf --bundle case.zip --key ed25519:<investigator key>
```

It fails if the PDF or the report content changed, if the signature does not verify against the investigator key you pass, or if the bundle is not the one the report names or does not verify. Without `--key` the signature is checked against the key inside the report and the result says so; compare it with the investigator key the investigator publishes. A corrected report is a new version that names the report it supersedes.

`kizari verify-report --bundle` is the full check: it verifies every event in the bundle and recomputes every sealed finding. A browser verification page is planned. It checks less: the report signature, the PDF and the bundle's manifest hash, but not the individual events and not the sealed findings. Use the command line for full bundle verification.

## Who writes reports

Report drafting and signing are part of the Kizari service, not the open package. What is open is everything a recipient needs to check a report without trusting Kizari: `kizari verify-report` and `kizari verify`.

A technical finding says what the records show. It does not decide legal liability.
