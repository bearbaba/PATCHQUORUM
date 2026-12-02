# PATCHQUORUM V1.0 — Project Explorer evidence

**Evidence before execution.**  
Submission: 2026-12-02 · GenLayer Studionet · Governance / Proposal Screening / Quorum Enforcement

## Review entry points

- [Live application](https://patchquorum.vercel.app)
- [Video: live wallet-signed workflow, English narration and subtitles](https://youtu.be/w67j0r1HBLU)
- [PatchTribunal contract](https://explorer-studio.genlayer.com/address/0x732B0C53B62D8ffA0a7F08d7a79C0E346F5eFfDC)
- [DeploymentGate contract](https://explorer-studio.genlayer.com/address/0x6C6B8A37072c42520684B45057D78Cc34fC4b08f)
- [Studionet read-only verification — successful](https://github.com/bearbaba/PATCHQUORUM/actions/runs/46607048888)
- [Repository verification — successful](https://github.com/bearbaba/PATCHQUORUM/actions/runs/46616116655)

## Problem and architecture

Security patch evidence is not itself permission to execute. PATCHQUORUM separates evidence assessment from authorization. [PatchTribunal](../contracts/PatchTribunal.py) anchors the case scope and reviewer, evaluates source evidence using GenLayer consensus, and retains assessment revisions. [DeploymentGate](../contracts/DeploymentGate.py) enforces the pinned tribunal, scope and decision digests, owner/reviewer roles, current revision and single-use trial lifecycle.

The evidence assessment is probabilistic; the authorization checks are deterministic. The application targets security teams, infrastructure operators and autonomous agents. A trial marker is a scoped testnet authorization, not a production deployment or a universal security guarantee.

## Reproduce the workflow

Use two distinct Studionet wallets with testnet GEN. The designated reviewer must be a wallet you can sign with.

1. Connect the owner wallet and open **New Patch Case**. Load the example, replace the reviewer with your second wallet address, inspect the sealed fields, and sign case creation.
2. Open **Evidence Review**, submit assessment, and wait for the transaction outcome and state readback. Inspect each source finding and the current assessment revision. Do not force a supported result if the sources disagree or are unavailable.
3. If the assessment supports the exact scope, open **Trial Approval** and sign the trial request as owner.
4. Switch to the designated reviewer wallet and sign approval.
5. Switch back to the owner wallet and consume the approved authorization once.
6. Open **Audit Trail**; inspect the case, revision, authorization and transaction receipts. Expect the successful lifecycle PENDING → APPROVED → CONSUMED. The UI disables further consumption. Confirm actual chain state and execution, not only a submitted or accepted transaction label.

The historical example is USN-8087-1 / CVE-2026-26007, Ubuntu:22.04:LTS, python-cryptography, version 3.4.8-1ubuntu2.3. Sources: [OSV record](https://api.osv.dev/v1/vulns/USN-8087-1), [Ubuntu advisory](https://ubuntu.com/security/notices/USN-8087-1). The sources share upstream provenance; they should not be characterized as fully independent. [USN-8087-2](https://ubuntu.com/security/notices/USN-8087-2) describes a subsequent regression fix. This historical example is not a recommendation to install the demonstrated version.

## Live evidence

The linked demo records a separate fresh case, `9f33d3fc286645b1a8f134920f4c4319`, with a supported assessment at revision 3 and the successful owner/reviewer trial lifecycle. Waiting periods were edited in the video. The following receipt index is from an **earlier successful end-to-end run**, not the recorded revision-3 case; it provides independently navigable explorer links for review.

Earlier case: `f0670be0b7a24f849f68fc861f72746a` (revision 1).

| Step | Signer | Transaction explorer |
| --- | --- | --- |
| open_case | Owner | [Receipt](https://explorer-studio.genlayer.com/tx/0xa3d1663a67662884272df529f1fab7406b929bd84a13f7cbec2f8f08277c7cc8) |
| assess | Owner | [Receipt](https://explorer-studio.genlayer.com/tx/0xb26df1892eb1be9f8398fd019205c61eb745ee8435275749c9dcabba4a0f3aa3) |
| request_trial | Owner | [Receipt](https://explorer-studio.genlayer.com/tx/0x0dbc01ebc8432c8b0bc8004ba7bd37998cec2f0a293b831ccf49c53cdb1ded21) |
| approve_trial | Reviewer | [Receipt](https://explorer-studio.genlayer.com/tx/0xc3507bf723daf0031177b8f79c726b82e158ccbf016753274afdf3f9f4662ab5) |
| consume_trial | Owner | [Receipt](https://explorer-studio.genlayer.com/tx/0xdca08706a83251184a93695c9fdd4f12393acaba7c6c1c97b7255e6037635763) |

The receipts and case identifiers are recorded from the previous live sessions. Reviewers should independently inspect the explorer and contract state. The read-only workflow verifies deployed contract bindings; it is not a substitute for signed write transactions.

## Verification boundaries

- Repository mock tests and build checks are not proof of live GenVM execution.
- One-time use and stale-revision guards are implemented in the gate and covered by repository tests. The successful live consumption and UI guard are demonstrated; a separate direct on-chain replay rejection transaction has not been demonstrated.
- Evidence retrieval may fail or yield inconclusive results. A failed transaction must not be presented as a successful assessment.
- No production patch installation, mainnet execution, or independent security audit is claimed.

See also [architecture](ARCHITECTURE.md), [consensus](CONSENSUS.md), [deployment](DEPLOYMENT.md), and [historical example instructions](LIVE-DEMO.md).
