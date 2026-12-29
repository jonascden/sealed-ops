# Threat Model

`sealed-ops` is a lightweight, zero-daemon governance and evidence layer for solo founders and small teams running heterogeneous agents and scripts. Be clear about what it defends against on its own, and what requires cryptographic signing and repository controls.

## What `sealed-ops` Protects Against (Out of the Box)

1. **Accidental & autonomous agent drift:**
   - Unsealed edits, silently dropped files, stray OS/build artifacts (`.DS_Store`, `__pycache__`, `.tmp`), symlink escapes, and cross-OS CRLF line-ending drift.
2. **Rounding-masked gate failures:**
   - Agents reporting rounded prose ("0.00% error") when the raw value in `METRICS.json` (`0.004`) crossed the preregistered threshold. Exact decimal arithmetic (Python `Decimal`, Go `big.Rat`) evaluates raw values and flags rounding-masked failures.
3. **Silent input mutation:**
   - Re-hashing `--pinned-inputs` post-run proves read-only inputs were not altered during execution.
4. **Premature close-outs & duplicate ledger writes:**
   - Cross-platform exclusive file locks serialize appends; idempotent `JOB_ID` checks block duplicates; `--requires-logged` blocks close-outs until audit rows exist.
5. **Silent historical ledger edits:**
   - Every row carries `PREV_SHA256` and `ROW_SHA256` chained from the 64-zero genesis hash. Editing, deleting, or reordering any historical row breaks `ledger-verify`.
6. **Self-review & ungrounded reviews:**
   - `review-gate` rejects `writer == reviewer` and embeds `METRICS_SHA256`, `PREREG_SHA256`, and `GATES_SHA256` in `REVIEW.md`, which `verify --require-verdict` checks against the actual files.

7. **Unverified adversarial handoffs (`defend-check` / `verify --require-defend`):**
   - Prevents recycled or backdated defenses (`DEFEND.timestamp < ATTACK.timestamp`), transitive hash drift across `PREREG.md` / `METRICS.json` / `ATTACK.md` / evidence artifacts, 3-way role collisions (`worker`, `attacker`, `defender`), duplicate JSON key parser differentials, verdict inflation, self-citation of `ATTACK.md` or `DEFEND.md` as mitigation evidence, and packet-escaping paths or symlinks.

## What Plain Checksums Do NOT Protect Against

Without cryptographic signing and external pinning, a **hostile actor with write access** to the packet directory and ledger can:
- Modify a packet file, rewrite `REVIEW.md`, and re-run `seal --force`.
- Spoof `--writer` and `--reviewer` role names (role strings are not cryptographic identities).
- Rewrite the entire ledger from row 1 and recompute every `ROW_SHA256`.

## Closing the Gap for Higher-Assurance Workflows

Pair `sealed-ops` with three lightweight controls already built in:

1. **OpenSSH-signed in-toto attestations (`attest --sign-key` + `verify --require-signer`):**
   - Reviewers sign `ATTESTATION.json` (an in-toto Statement v1 over `SHA256SUMS`, `METRICS.json`, `REVIEW.md`, and `PREREG.md`) with their own SSH key using standard `ssh-keygen -Y sign`.
   - CI or a human verifier checks `verify --require-signer <id> --allowed-signers <file>`. A writer without the reviewer's private key cannot fabricate a passing attestation.
2. **Externally pinned ledger head (`ledger-verify --expected-head <sha256>`):**
   - Pin the latest `head_sha256` in a protected Git tag, CI artifact, or external log. Rewriting historical rows changes the head hash and fails `--expected-head`.
3. **Git branch protection + GitHub Actions Environments:**
   - Require signed commits on `main` and human reviewers on the `production` Environment (see `examples/ci/verify-packet.yml`).

## v0.5.0 Threats Addressed

- **Secret, private-IP, and host-path leakage in packets:** Mitigated by `sealed-ops lint <packet>` before `seal`, catching PEM private keys, common token prefixes, high-entropy secret assignments, RFC 1918 IPv4 addresses, absolute home paths, oversized binaries, and CR bytes.
- **Framing bias & silent truncation in automated arbitration:** Mitigated by `sealed-ops synthesis-check` and `verify --require-synthesis`, which enforce paired weaken/strengthen probes, non-writer Position-2 independence, and explicit `INFRA_TRUNCATION` / `UNSCORED` classification whenever `finish_reason == "length"` (preventing truncated outputs from being misread as pass or fail).
- **Workflow drift between steps:** Mitigated by `sealed-ops next <packet>`, `init --role`, and fleet-wide `sealed-ops status <root>`.
