# PATCHQUORUM — V1.0 release candidate

Deploy two Intelligent Contracts in order on Studionet:
1. `contracts/PatchTribunal.py` — no constructor parameters. Anchors immutable scope and reviewer, evaluates OSV and Ubuntu evidence through validator consensus, and preserves revisions.
2. `contracts/DeploymentGate.py` — constructor `tribunal_address` is the deployed first contract address. Checks pinned tribunal, scope and decision digests, signer roles, stale revisions and replay.

Set NEXT_PUBLIC_TRIBUNAL_ADDRESS and NEXT_PUBLIC_GATE_ADDRESS and rebuild. Use two distinct testnet wallets and the website root. No real GEN. Studionet deployment and prior live workflow evidence are documented in the Project Explorer evidence file. No mainnet or production deployment is claimed. Trial markers are not production deployment authorization.

Run python -m unittest -v, npm install, npm run typecheck, npm run build. See docs/LIVE-DEMO.md. Mock tests are not GenVM proof. Earlier single-contract prototype retained in prototypes/ for regression testing; earlier three-contract experiments remain in Git history.

## Project Explorer submission

[Live demo, deployed contracts, steward verification steps and transaction evidence](docs/PROJECT-EXPLORER.md).
