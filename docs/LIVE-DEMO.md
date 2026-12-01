# Historical Studionet demo (not a live result)

Historical CVE-scope exercise only. USN-8087-2 reports a regression in the original fix; do not install this version on the basis of this demo.

Example fields in order: `USN-8087-1`, `CVE-2026-26007`, `USN-8087-1`, `Ubuntu:22.04:LTS`, `python-cryptography`, `3.4.8-1ubuntu2.3`.
Control: replace final field with `3.4.8-1ubuntu2.2`. These are candidate inputs, not observed verdicts.

Sources: https://ubuntu.com/security/notices/USN-8087-1

Context: https://ubuntu.com/security/notices/USN-8087-2

1. Connect owner on Studionet; choose a different reviewer wallet.
2. Load historical example, sign open_case, verify FINALIZED and readback.
3. Assess evidence, verify decision and revision.
4. If supported, request trial; switch to reviewer, approve; switch owner, consume once. A trial marker is not deployment authorization.
5. Run control in a fresh case; record actual result without forcing a verdict.
