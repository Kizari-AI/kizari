# Redaction

Redaction runs inside your process, before an event is hashed, signed, written or sent. A redacted value never leaves the process.

## Turn it on

=== "Python"

    ```python
    kizari.init(..., redactor=kizari.Redactor(patterns=["email", "card", "us_ssn", "phone"]))
    ```

=== "TypeScript"

    ```ts
    new Recorder({ ..., redactor: new Redactor({ patterns: ["email", "card", "us_ssn", "phone"] }) });
    ```

Without a redactor nothing is redacted.

## Rules

| Rule | What it does |
| --- | --- |
| Fields | Any value under a key with one of these names (case-insensitive) is replaced whole. Defaults: `password`, `passwd`, `secret`, `api_key`, `apikey`, `access_token`, `refresh_token`, `authorization`, `ssn`, `card_number`, `cvv`, `cvc` |
| Patterns | Matches inside strings are replaced. Built in: `email`, `card`, `us_ssn`, `phone`. You can add your own as `(name, regex)` pairs |
| Hooks | Your own functions, called with `(event_type, payload)` after the rules, returning the payload to record |

```python
redactor = kizari.Redactor(
    fields={"password", "api_key", "date_of_birth", "iban"},   # replaces the default list
    patterns=["email", ("order_token", r"tok_[A-Za-z0-9]{24}")],
)
```

Passing `fields` replaces the default list, so include the defaults you still want.

## What a redacted value looks like

A whole value becomes a marker:

```json
{"$redacted": "sha256:9f2c...", "rule": "field:password"}
```

A match inside a string becomes a token: `[redacted:email:sha256:...]`.

The hash is over the original value. Because redaction happens before hashing and signing, signatures still verify on the redacted record.

## Proving a later disclosure

If a redacted value must be disclosed later (to a regulator, in a dispute), anyone can check that the disclosed value is the one that was redacted:

=== "Python"

    ```python
    from kizari.recorder import check_disclosure
    check_disclosure(marker_or_token, disclosed_value)   # True or False
    ```

=== "TypeScript"

    ```ts
    import { checkDisclosure } from "@kizari/recorder";
    ```

## Limits

- `run.start` and `run.end` are not redacted. Do not put personal data in `trigger`, `subject` or other run start fields. Use an internal reference such as `ticket:8812`.
- Low-entropy values (a four digit PIN, a yes or no) can be guessed from their hash. Leave such values out of payloads altogether.
- Redaction applies to structured data. The framework integrations parse JSON that arrives as text so that field rules reach it; the details are on the framework pages.
- Test it. Run the agent with a known fake secret and assert that the secret does not appear in any recorded payload.
