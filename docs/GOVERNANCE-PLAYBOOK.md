# Governance Playbook

Practical operating rules for a solo founder or small team running a digital company with multiple AI agents and machines across Linux, macOS, and Windows. The Go and Python CLIs in this repository enforce the mechanical parts; this playbook covers the judgment around them.

## 1. Tiered approval governance (the Alpha Rule)

Split decisions into two tiers.

**Human-only gates.** Only the founder or designated human operator may approve:

- Spending money, upgrading plans, or enabling usage-based billing.
- Installing software, changing credentials, or granting new access.
- Production deployment, release, or promotion of a candidate.
- New product or project direction.
- Exceptions to a safety rule.
- A FAIL verdict against a prior founder ruling.

**Autonomous technical adjustments.** Agents may proceed without interrupting the founder when:

- The writer and an independent reviewer agree (writer != reviewer).
- If they disagree, a third independent model breaks the tie, and the tiebreak is logged.
- The outcome is appended to the ledger.

Anything that touches a human-only gate is staged as a candidate and waits.

## 2. Sealed packets as the unit of work

- Scaffold with sealed-ops init, then write PREREG.md (including machine-readable gates) before running.
- Pin input SHA-256 hashes before running and re-hash them afterward.
- Each worker writes into its own timestamped or versioned packet directory. Workers never write into shared live stores.
- Seal with SHA256SUMS (or --algo md5 for legacy workflows), verify read-only, then hand off.

## 3. Append-only ledger & integrity verification

- One ledger per lane or company, appended only through ledger-append.
- **Local-disk lock rule:** The ledger and its .lock file must reside on **local disk** on the coordinating host, never on an SMB or NFS network mount where advisory locks are unreliable.
- Never edit or delete historical rows. Corrections are new rows; superseded decisions get a -SUPERSEDED row that references the original.
- A job ID appears once, except for its distinct -CLOSEOUT or -SUPERSEDED rows.
- Run ledger-verify regularly (or in CI) to confirm table structure, UTC timestamps, no duplicate IDs, and no malformed/corrupted lines.
- Founder rulings are logged as RULING rows so they survive chat scrollback. rulings-index regenerates the active list.

## 4. Close-out gates

- A dispatch stays IN_PROGRESS until every dependent item is verified.
- If independent verification is required, the close-out row must name the audit row with --requires-logged. The close-out is refused until that audit is on the ledger.
- Close-out means "technically reviewed", not "released". Release is a separate human approval row.

## 5. Independent, artifact-grounded review

- Reviewers read raw artifacts: METRICS.json, output files, hashes, and an independent precheck. They do not sign off on the writer's prose alone.
- Compare raw unrounded values to gates using exact decimal arithmetic. A value of 1.0001 that a summary rounds to 1.000 fails a <= 1.0 gate.
- Give model reviewers a read-only view: stage lightweight text and JSON reports in a separate directory and disallow command execution.
- Pair writer != reviewer role checks with distinct provider/model IDs or signed CI attestations for high-stakes releases.

## 6. 24/7 work with quiet-hours roll-up

- Background building, testing, and reviewing can continue overnight.
- Founder notifications pause during quiet hours and roll into a morning brief: what finished, what is waiting on a human gate, what failed, and what needs a decision.
- Human-only gates never auto-approve just because nobody is awake.

## 7. Reconciliation before dispatch

- Before dispatching new work, scheduled automations reconcile the queue against live in-flight work and the ledger.
- Do not interrupt an active build, and do not dispatch a job that is already running or already closed.

## 8. Read-only hygiene audits

- Daily: compare the work queue with the ledger. Flag stale, duplicate, retired, or already-closed items. rulings-index --queue does this without modifying either file.
- Weekly: list every scheduled task, cron entry, and background service on every host. Flag anything untracked, orphaned, or no longer needed. Report only; removal is a human decision.

## 9. Inspectable output rule

At milestones, require concrete artifacts: previews, diffs, output files, or structured metrics. A status message saying work is done is not evidence.

## 10. Pre-audit stop-gates and isolated prototypes

- Before an expensive build, run a cheap read-only pre-audit to surface structural blockers.
- Prove a risky fix in an isolated minimal prototype, have it independently reviewed, and only then propose merging it.

## 11. Versioned schema contracts

- Cross-desk and cross-machine handoffs use versioned JSON schemas (see schemas/).
- Every handoff carries a schema version and any required context headers (units, currency, time zone, or source system), plus the pinned hashes it was produced from.
- Receivers reject mismatched versions or stale pins instead of guessing.

## 12. Multi-machine handoff over shared storage

- Each machine writes to its own drop folder on shared storage.
- The coordinating hub copies or verifies packets read-only before booking them onto its **local-disk** ledger.
- Use LF line endings everywhere (seal --normalize-lf on Windows when needed) and reject OS metadata files so cross-platform copies stay reproducible.

## 13. Subscription-safe pacing

- Serialize model CLI calls per host with cli-lock (lock directory on local disk).
- Prefer consumer subscription sign-in; strip pay-per-token API keys from child environments with --strip-api-keys.
- Check usage before each call and stop at the cap (default 80%).
- Enforce per-provider cooldowns, and batch independent reviews into one slot where possible.
- Run deterministic local checks while a cooldown counts down.
- Check host load before heavy local work (note: on Windows where 1-minute load average is unavailable, cli-lock warns explicitly rather than silently ignoring --max-load).

## 14. Failure modes these guardrails catch

| Failure mode | Guardrail |
| --- | --- |
| CRLF endings, bytecode caches, or resource forks introduced by another OS | Streaming LF-only checks, opt-in --normalize-lf, stray-artifact rejection |
| A file added or changed after handoff | Unlisted-file detection and SHA-256 checksum verification |
| A "read-only" tool that writes to its input | Pinned-input re-hashing |
| A summary that rounds a failing metric to the pass boundary | Exact-decimal unrounded gate evaluation with exact margins |
| Summary drift: wrong counts, swapped labels, stale baselines | Artifact-grounded independent review |
| An agent approving its own work | writer != reviewer |
| A reviewer calling a candidate "ready to ship" | REVIEW_ONLY / DERIVED_NOT_ACCEPTED header and promotion-language notes |
| Close-out before independent audit | --requires-logged dependency gate |
| Duplicate, corrupted, or malformed ledger rows | Ledger idempotency and ledger-verify |
| Old rulings silently narrowed or lost | RULING rows and the derived rulings index |
| Queue rot: stale, duplicate, or already-closed items | Read-only queue audit |
| Parallel CLI calls racing on one session or tripping limits | Cross-platform cli-lock mutex |
| Flat-rate plans pushed into overage | Usage cap, cooldowns, API-key stripping |

## 15. Independent-witness evidence binding

## Trigger-Gated Antagonistic Synthesizer & Boundary Probes (v0.5.0)

1. **Zero overhead on clean passes:** Probes and the Position-2 synthesizer run only when a declared `uncertainty_zone`, `reviewer_split`, or `gate_fail` trigger fires.
2. **Paired weaken + strengthen probes:** Every probes record includes at least one `weaken` (false-pass pressure) and one `strengthen` (false-fail pressure) probe. Pairing both probes in one call ran ~5.3× faster in early findings (small sample, 3 targets per arm).
3. **Position-2 independent arbitration:** The synthesizer is strictly non-writer (`synthesizer != writer`) and advisory only — it never promotes or halts autonomously. In early findings (3 targets per arm), the Position-2 synthesizer caught 3 of 3 seeded defects with 0 false alarms.
4. **Retry-on-Truncation Guard** *(derived from an observed failure, not yet re-tested)*: Do not run reasoning models with a fixed low `max_tokens` (e.g. 900); in early testing, low caps caused 3 of 3 truncation false alarms before JSON emission. Always classify `finish_reason == "length"` as `INFRA_TRUNCATION` / `UNSCORED`, log each retry in `retries[]`, and escalate to a human if retries are exhausted.
5. **Negative controls before trusting automated graders:** Always verify that a known-bad negative control fails before trusting an automated grader's pass verdict (mark failed negative controls `INVALID_CONTROL`).
6. **Effectiveness reporting:** Run `sealed-ops report <ledger> --packets <root>` periodically to track first-pass gate rate, review rejection rate, reviewer-catch rate, median prereg-to-close time, and reopen counts.
