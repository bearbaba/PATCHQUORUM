# V2 — three-contract architecture (candidate)

Deploy in order on Studionet:
1. `ReleaseAnchor.py`: no constructor arguments.
2. `PatchTribunal.py`: pass the registry/anchor address.
3. `DeploymentGate.py`: pass the same registry and tribunal addresses.

The registry binds an immutable subject, owner and distinct reviewer. The tribunal reads the scope directly from the deployed registry, independently obtains and evaluates evidence, and preserves every decision revision and digest. The third contract reads the current decision directly from both pinned contracts, rejecting a wrong scope, stale revision, wrong signer or replay. A distinct reviewer may approve a single-use trial marker, not a production deployment authorization. Owner/reviewer may revoke it; a new assessment invalidates any older approval. No wall-clock expiry in this candidate.

Use two distinct testnet accounts, no real GEN. V1 contract and frontend remain available as the previously tested single-contract baseline. V2 has not yet been compiled in GenVM or tested live. Do not submit it as verified before integration and readback.
