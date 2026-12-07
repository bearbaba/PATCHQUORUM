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

## Upgrade evidence — 07/12/2026 (fresh Studionet demo)

Case `20261207a1b2c3d4e5f60718293a4b5c` (USN-8087-1 / CVE-2026-26007 / python-cryptography 3.4.8-1ubuntu2.3), owner = Muse demo wallet, reviewer = independent designated address:

- open_case `0xcc6d87b220b8c9c11026d7e3c1794eb256aa8ef0468c67916ff6e1dd1b2a9966` — FINALIZED SUCCESS
- assess revision 1 `0x3d48eb77322f2f1d18dca422080e3f5629784ec0af96f931d5d8f1417a27e5ae` — SUPPORTED_FOR_REVIEWED_SCOPE (OSV SUPPORT + Ubuntu SUPPORT, verbatim quote)
- request_trial rev1 `0xc03c078453729202ee2450eb5952daf5bbc572da5a68fb8042add29eb72a2a02` — REQUESTED
- approve_trial by owner (not reviewer) `0x61da812723e80cabc7e3c9ac6c2def900913ef2a3c871d2321c83baaaffefe7c` — FINALIZED ERROR, state unchanged
- consume_trial before approval `0x585355ec1f5cf087b4b30d89f64a2236ae705c3a76ee030f61fd09fe1f4f9f3f` — FINALIZED ERROR
- re-assess `0x6bd70d6fd8f57e09ba5dd0c63640dccae155a393b7f8aa67b4ace39c87a49cae` — revision 2 SUPPORTED
- stale revision 1 request/approve/consume `0xb63bc34e72d11796e09b24c5f6b5411c94f1568e0d3cbf4c6e2fe25d510ad091` / `0x917c885f750a992a676c8f1397eeb1a57622c1e0ce9ab885b396b000025461aa` / `0x0d09e5c9ca35df62ed39fc906167891f90b5235c19430a0b5bf0cbea59293a6a` — all FINALIZED ERROR
- request_trial rev2 `0x4d43226520ab69142a15cd27b7c5809dceef940f4e7cf9cc4c7d5c0fb725737d` — REQUESTED; owner approve `0xf40fcaf117e00eca1d8f72b0859257c97274dac90dd2266f32fdcdf88d2659ea` and unapproved consume `0x8fd96d404d79a927d09b306139f04ec5e159314790f76320e5c1a6d1c785869e` — FINALIZED ERROR

Control case `20261207c0ffee1234567890abcdef12` (still-vulnerable 3.4.8-1ubuntu2.2): assess `0xf2803c0aaa97fd3cdbee1069cd57c7b016add31fdfc2ebb851c7287dd89b9df9` — REFUTED (OSV CONTRADICT); request_trial `0xe05322a1dce58bcfc77b4006082c0ba55fc247a78f36b96e3be94bd4d50e5e6c` — FINALIZED ERROR, no record.

Tests re-run 07/12/2026: 26/26 Python unit tests pass; genvm-lint clean (PatchTribunal 6 methods, DeploymentGate 7 methods). Transcript: `tests/studionet-control-transcript.txt` (control + receipt verification).

### Replay-consume proof (07/12/2026, second demo wallet as reviewer)

Case `20261207b1b2c3d4e5f60718293a4b5c` — owner = Muse demo wallet, reviewer = second testnet demo wallet `0xFC9eD9C21195177759Ff17cf8B89E16C8599401b` (created with owner approval, funded with test GEN):

- open_case `0x6b96a9986776c20a142e18fe7cf5badc77930a43ba16b0f6a07e27cacb6a33c4`
- assess `0x3f75a440fc953d819424a865e41dc75e8f4844f62d174e21c5a5c08bdc0188a7` — SUPPORTED_FOR_REVIEWED_SCOPE revision 1
- request_trial `0x7287a21c55294e895c3c8f940e18fad021123d6e3f1571f871377be6fdfb183a` — REQUESTED
- approve_trial by reviewer `0xd691fce9793675b6a7d1137348272bb58214587143ea94b4aa1fc6ebbffb7946` — FINALIZED SUCCESS, status APPROVED, usable=true
- consume_trial `0x1930af1fc3b8487d7fb4118d14e43f7201e31b3d400ded34ae37920142439bb4` — FINALIZED SUCCESS, status CONSUMED
- consume_trial replay `0xc6a7c064b763897f64264d55d4ebfe3a94c3f266ea1a35dfe92a366c3d95700c` — FINALIZED ERROR, status stays CONSUMED
- approve_trial after consume `0x480719a6ca6a297e3561eceb62c1f488a5ebd6b661e5ebf6eb373969417e99f7` — rejected, status stays CONSUMED

Transcript: `tests/studionet-replay-transcript.txt`.
