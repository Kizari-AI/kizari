# Contributing

Thank you for helping. Issues and pull requests are welcome.

## Before you start

- For a change in behaviour, open an issue first so we can agree on the
  approach.
- Start each behaviour change with a failing test. Test both the failure
  and a legitimate case. Changes to signed data or verification need tamper
  tests and a compatibility test for the existing formats.
- Use synthetic data and disposable keys in tests and examples. Never commit
  real customer data, secrets or private signing keys.

## Developer Certificate of Origin

Every commit must be signed off under the
[Developer Certificate of Origin](https://developercertificate.org/):

```
git commit -s
```

This adds a `Signed-off-by:` line stating that you wrote the change or have
the right to submit it under the Apache 2.0 licence.

## Running the checks

```
pip install -e 'python[dev]'
pytest python/tests

cd js
npm ci
npm test          # Node 22.18 or later
npm run typecheck
```

`python scripts/check_dist.py all` builds the wheel, sdist and npm tarball
and installs each one outside the checkout, as CI does.

## How changes reach a release

This repository is published from Kizari's internal monorepo by a one-way
export. A pull request merged here is brought back into the internal
repository through a reviewed change before the next export, so it is not
lost when the export runs.
