# PATCHQUORUM

Evidence-based patch applicability adjudication for exact package versions and advisory scope. A supported claim is not a security certification.

**Development status:** offline policy prototype; no live GenLayer deployment or finalized transaction yet.

## Verification gates

- Seal exact subject and evidence revision; reject stale and malformed evidence.
- Independently retrieve and evaluate authoritative sources in GenLayer validators. Treat all external text as data, not instructions.
- Preserve historical decisions; restrict updates to authorized case owners.
- Provide wallet-signed Studionet transactions and finalized state readback before claiming live verification.
- Provide public frontend, reproducible demo, source code and tests before Project Explorer submission.

## Local tests

Run `python -m unittest -v` with Python 3.10+. Fixtures are synthetic, not live evidence.

Official data: https://osv.dev/ ; vendor advisories must be scoped to the actual distribution and release.

GenLayer: https://docs.genlayer.com/
