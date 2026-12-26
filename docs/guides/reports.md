# Investigation reports

A Kizari report comes as `report.pdf` and `report.json`. One Ed25519 signature by the investigator binds the report content, the exact PDF bytes and the hash of the evidence bundle the report is about. Check all three:

```
kizari verify-report report.json --pdf report.pdf --bundle case.zip --key ed25519:<investigator key>
```

It fails if the PDF or the report content changed, if the signature does not verify against the investigator key you pass, or if the bundle is not the one the report names or does not verify. Without `--key` the signature is checked against the key inside the report and the result says so; compare it with the investigator key the investigator publishes. A corrected report is a new version that names the report it supersedes.

`kizari verify-report --bundle` is the full check: it verifies every event in the bundle and recomputes every sealed finding. A browser verification page is planned. It checks less: the report signature, the PDF and the bundle's manifest hash, but not the individual events and not the sealed findings. Use the command line for full bundle verification.

### Reports for an insurer or a dispute

A report says who it is issued for: `internal`, `customer`, `insurer` or `dispute`. The last two need a second review: `review.json`, signed by another person with their own key. It names the exact signed report, the reviewer's answer to each review check, any ties to a party in the case, and the decision. Pass it with the report:

```
kizari verify-report report.json --pdf report.pdf --bundle case.zip --key ed25519:<investigator key> --review review.json --reviewer-key ed25519:<reviewer key>
```

A report for an insurer or a dispute fails without a review. It also fails if the review was signed with the investigator's key or name, is about another version, was changed, or returned the report. A review shows that the holder of the reviewer key signed those answers. It cannot show that they are right, or that two differently spelled names are two people: check who the keys belong to. Give the reviewer key as well: a key known only from the review itself does not count. Reports issued before this rule are format 0.1, name no audience and are checked as before. A report that names an audience is format 0.2, which releases up to 0.5.0 refuse with `unsupported_version`: use `kizari` 0.6.0 or later to check it.

## Signing a second review

The reviewer signs on their own machine with their own key, made once with `kizari keygen reviewer.key`. Put `report.json`, `report.pdf` and `case.zip` in one folder and read the report against the evidence first. `kizari review --help` lists the checks:

```
kizari review . --key reviewer.key --reviewer "Full Name" --investigator-key ed25519:<investigator key> --conflicts none --decision approve --confirm evidence_verifies --confirm findings_follow --confirm alternatives_considered --confirm limits_stated --confirm no_legal_conclusions --confirm conflicts_disclosed
```

It checks the report, its PDF and the evidence, refuses the investigator's own key or name, and writes `review.json`. An approval needs evidence that verifies and every check confirmed. `--decision return --notes-file reasons.txt` returns the report instead. Nothing is sent anywhere. The command needs `kizari` 0.7.0 or later.

## Who writes reports

Report drafting and signing are part of the Kizari service, not the open package. What is open is everything a recipient needs to check a report without trusting Kizari, `kizari verify-report` and `kizari verify`, and `kizari review`, so that a second reviewer needs nothing from us but the files.

A technical finding says what the records show. It does not decide legal liability.
