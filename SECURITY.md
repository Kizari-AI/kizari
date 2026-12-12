# Security policy

Please report vulnerabilities privately by email to **sid@kizari.us**, not
in a public issue or pull request. Include the affected package and
version, the steps or a minimal reproducer, and what you expected to happen.

We aim to acknowledge a report within three working days and to agree a
disclosure date with you. Please give us a reasonable time to release a fix
before publishing details.

In scope: the `kizari` Python package and the `@kizari/recorder` npm
package in this repository, in particular anything that lets a changed,
missing, reordered or forged record pass `kizari verify` or
`kizari verify-report`, leaks redacted values, or exposes a signing key.

Out of scope here: the hosted Kizari services. Report issues with them to
the same address.
