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

- Two reviewers who both read the same writer-digested summary count as **one witness**, not two. Agreement between them repeats the writer's framing; it does not corroborate it.
- Each reviewer inspects the raw artifacts directly: `METRICS.json` values, output files, and hashes. A review based only on the writer's `RESULT.md` prose is not independent evidence.
- When recording a review, note which raw artifacts the reviewer inspected. For high-stakes releases, prefer reviewers that read different raw evidence (for example, one re-runs a deterministic check and one inspects outputs) over two readers of one summary.
- `review-gate` supports this mechanically by evaluating raw `METRICS.json` against preregistered gates and binding `METRICS_SHA256`, `PREREG_SHA256`, and `GATES_SHA256` into `REVIEW.md`.

## 16. Non-compensable hard gates and frozen failures

- Every numeric gate evaluated by `review-gate` is a hard gate. If any gate fails on the raw value, the verdict is `FAIL`, even when the writer or reviewer verdict says `PASS`.
- Soft checklist points (documentation quality, style, extra notes) never compensate for a failed hard gate. Record them as notes, not as offsets.
- Pin the grader: record an optional `grader_version` in `METRICS.json` (see `schemas/metrics.schema.json`) and keep the rubric in the preregistered `PREREG.md`, whose hash is bound as `PREREG_SHA256`.
- On every `FAIL`, freeze the inputs, rubric, and model tag used for that attempt (pinned-input hashes, `PREREG_SHA256`, `grader_version`, and the model identifier in the ledger notes). A later **replay** re-runs exactly those frozen inputs to reproduce the failure. A **fresh re-evaluation** changes an input, rubric, or model and must be a new versioned packet with its own prereg commitment, never a rewrite of the failed one.

## 17. Structured failure and permission states

- `BLOCKED_PERMISSION` (reason `scope_unknown`) is an explicit scheduler state for work whose permission or scope is unclear. It parks only the lanes that depend on that permission; independent lanes keep running.
- A `BLOCKED_PERMISSION` row is not a `FAIL` and not an approval. It clears only when the scope is resolved by the party that owns that permission, and the resolution is logged.
- Every `FAIL` row should carry a structured `unblock_condition` in its notes, for example `unblock_condition=independent re-review of packet-v2 with G1 passing`. The worker that failed cannot declare its own unblock condition met; clearing it requires the independent reviewer or the human owner named in the condition.
- Before replaying any parked or failed job, re-run `rulings-index` on the live ledger and check the current rulings. An approval that was later superseded or revoked must not be replayed from a stale copy of the rulings.

## 18. Atomic budget reservation and billing-safe failover

- A passive usage meter read before dispatch lets parallel workers each see the same remaining quota and double-spend it. Reserve budget atomically per `(task, attempt)` before dispatch: one reservation row or slot per attempt, taken under the same local lock that serializes the call.
- Count a retry as a new attempt with its own reservation. Release or reconcile reservations when an attempt ends.
- Keep a strict provider allowlist. Every attempt, including retries and failovers, runs with `cli-lock --strip-api-keys` (or an equivalent environment scrub) so an automatic failover after a rate-limit response (HTTP 429) can never silently fall back to pay-per-token API billing.
- If no allowlisted flat-rate provider is available, park the job instead of switching to a billed provider. Enabling usage-based billing is a human-only gate (section 1).

## 19. Staleness heartbeats, minimal-state handoffs, and local-first offload

- Persist each job's last-completed timestamp outside process memory (for example, on the ledger or in a small state file on local disk). A job that never starts logs nothing, so staleness is detected from the missing or old persisted timestamp, not from the absence of an error.
- Keep handoffs as minimal-state checkpoints: the next action plus the exact state needed to continue (packet path, pinned hashes, ledger head). Do not hand off chat transcripts.
- Keep local system prompts byte-identical across calls so a local model runtime can reuse its KV cache. Put per-job variation after the fixed prefix.
- Use calibrated local-first offload rules: send routine, checkable work to local models first, and escalate to hosted models only when the task needs it. Pair this with 1-slot controls per provider and round-robin fairness across lanes so one busy lane cannot starve the others.

## 20. Attack / Defend Revision Control

When a packet carries high operational or security risk, insert an explicit adversarial loop between execution and sealing using four distinct roles (`planner`, `worker`, `attacker`, `defender`, plus independent `reviewer`):

1. **Hash-cycle ordering:** `ATTACK.md` binds `METRICS.json` and `PREREG.md` -> `DEFEND.md` binds `ATTACK.md` and local evidence -> `sealed-ops defend-check <packet>` -> `sealed-ops seal <packet>` -> `sealed-ops verify <packet> --require-review-only --require-verdict PASS --require-defend`. If a fix changes `METRICS.json`, re-run `review-gate` and issue a fresh `ATTACK.md` round rather than mutating `METRICS.json` under an old `attack_sha256`.
2. **Severity disposition gates:** Every finding at or above `--fail-on` (default `high`; use `--strict` for `low`) requires a 1:1 disposition. `critical` findings cannot be `wont-fix` or `deferred`, and `accepted-risk` on a `critical` finding is rejected unless both an explicit human approval (`approved_by` or `approval_ref`), `residual_risk`, and `--allow-critical-accepted-risk` are supplied. `high` findings marked `wont-fix` or `deferred` require both `residual_risk` and `steering_note`.
3. **Verdict integrity & ledger traceability:** `MITIGATED` requires all blocking findings to be `mitigated`; `FAIL` always exits non-zero. Log `*-ATTACK`, `*-DEFEND` (using `MITIGATED`, `PARTIAL`, `ACCEPTED-RISK`, or `FAIL`), `*-AUDIT`, and `*-CLOSE` rows in the hash-chained ledger. Promotion remains a separate human decision.
