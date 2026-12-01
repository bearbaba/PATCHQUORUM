# Live-source demo candidate (not yet an on-chain result)

OSV USN-8087-1 and Ubuntu USN-8087-1 both identify CVE-2026-26007 for Ubuntu 22.04 LTS. The source package is python-cryptography; the vendor table lists binary python3-cryptography. Fixed version: 3.4.8-1ubuntu2.3. The sources share Canonical provenance: this is format and scope reconciliation, not two independent authorities.

- OSV ID: USN-8087-1
- CVE: CVE-2026-26007
- USN: USN-8087-1
- Ecosystem: Ubuntu:22.04:LTS
- Package: python-cryptography
- Version: 3.4.8-1ubuntu2.3

https://osv.dev/vulnerability/USN-8087-1
https://ubuntu.com/security/notices/USN-8087-1

Control case: 3.4.8-1ubuntu2.2 is listed as affected in OSV. Expected supported/refuted classifications are test hypotheses, not observed transactions. API access and runtime validation still required.
