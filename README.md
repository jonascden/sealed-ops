<div align="center">

# sealed-ops

### Agents produce evidence. Only a human promotes.

Deterministic, zero-dependency governance toolkit for multi-agent operations: sealed packets, hash-chained ledgers, independent review gates, Attack/Defend revision control, trigger-gated synthesizer arbitration, and read-only fleet auditing — shipped with full Go and Python stdlib parity.

[![CI](https://github.com/jonascden/sealed-ops/actions/workflows/ci.yml/badge.svg)](https://github.com/jonascden/sealed-ops/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/jonascden/sealed-ops)](https://github.com/jonascden/sealed-ops/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-34d399.svg)](LICENSE)

[**Interactive Landing Page & Ops Dashboard**](https://jonascden.github.io/sealed-ops/) · [Quick Start](#60-second-quick-start) · [Toolsets](#three-operator-toolsets) · [Agent Snippet](#drop-in-agentsmd-snippet) · [Threat Model](#threat-model-summary) · [Repo Map](#docs--repo-map)

<img src="docs/assets/architecture.svg" alt="sealed-ops architecture: Preregister -> Agent Runs -> Review Gate -> Seal -> Verify -> Human Promotes" width="880" />

</div>

---

## 60-Second Quick Start

### Install

**Go single binary (zero runtime deps, recommended):**
```bash
go install github.com/jonascden/sealed-ops/go/cmd/sealed-ops@latest
# or download a prebuilt binary from GitHub Releases
```

**Python 3.10+ stdlib reference (zero third-party deps):**
```bash
pip install git+https://github.com/jonascden/sealed-ops.git
```

### The 6-Command Loop

```bash
# 1. Scaffold a packet with role-scoped boundaries and acceptance gates
sealed-ops init packets/JOB-42 --job-id JOB-42 --writer worker-agent --reviewer reviewer-agent --role worker

# 2. Commit PREREG.md to the hash-chained ledger BEFORE any agent runs
sealed-ops prereg packets/JOB-42/PREREG.md --ledger LANE-LEDGER.md --job-id JOB-42-PREREG --owner planner-agent

# 3. (Worker produces raw unrounded METRICS.json + RESULT.md)
#    Run an independent reviewer against the preregistered gates (self-review is refused)
sealed-ops review-gate --metrics packets/JOB-42/METRICS.json --gates packets/JOB-42/PREREG.md \
  --writer worker-agent --reviewer reviewer-agent --out packets/JOB-42/REVIEW.md

# 4. Security-lint for secrets, private IPs, home paths, CR bytes, and oversized binaries
sealed-ops lint packets/JOB-42 --json

# 5. Seal into an immutable LF-only SHA256SUMS manifest
sealed-ops seal packets/JOB-42

# 6. Strictly read-only audit (human promotes on PASS)
sealed-ops verify packets/JOB-42 --require-review-only --require-verdict PASS
```

Check fleet state or effectiveness metrics anytime:

```bash
sealed-ops status packets/ --ledger LANE-LEDGER.md --json
sealed-ops report LANE-LEDGER.md --packets packets/ --md
```

---

## Three Operator Toolsets

Every command ships in both Go and Python with identical flags, sorted `--json` output, and exit codes (`0` pass, `1` check failed, `2` usage/IO/parse error).

### 1. Plan & Run
| Command | Purpose |
| --- | --- |
| `sealed-ops init <packet> [--role worker|reviewer|attacker|defender|synthesizer]` | Scaffold `CLAIM`, `PREREG.md`, `METRICS.json`, `RESULT.md`, plus an optional role-scoped `ROLE.md` contract |
| `sealed-ops prereg <PREREG.md> --ledger <path> --job-id <id> --owner <role>` | Hash `PREREG.md` (and optional `--gates`) into a hash-chained `PREREG` ledger row before execution |
| `sealed-ops cli-lock --provider <name> -- <cmd...>` | Single-host mutex with cooldown, load/usage guard, and API-key env stripping |
| `sealed-ops next <packet> [--json]` | Inspect packet state and print the single next command with flags pre-filled |

### 2. Review & Defend
| Command | Purpose |
| --- | --- |
| `sealed-ops review-gate --metrics <m> --gates <g> --writer <w> --reviewer <r>` | Evaluate raw unrounded decimals against preregistered gates; refuse `writer == reviewer`; bind SHA-256 digests into `REVIEW.md` |
| `sealed-ops defend-check <packet> [--fail-on high|critical|medium|low] [--strict]` | Verify Attack/Defend fenced JSON, 3-way identity separation (`worker != attacker != defender`), transitive hashes, and local evidence SHA-256 |
| `sealed-ops synthesis-check <packet> [--json]` | Verify optional trigger-gated `UNCERTAINTY_PROBES` + Position-2 `SYNTHESIZER` sidecars, non-writer independence, and truncation guards |
| `sealed-ops attest <packet> [--sign-key <openssh-key>]` | Emit an in-toto Statement v1 attestation (optionally signed with `ssh-keygen -Y sign`) |

### 3. Audit
| Command | Purpose |
| --- | --- |
| `sealed-ops seal <packet> [--normalize-lf]` | Write an LF-only `SHA256SUMS` manifest covering every packet file |
| `sealed-ops verify <packet> [--require-review-only] [--require-verdict PASS] [--require-defend] [--require-synthesis] [--require-signer <id>]` | Strictly read-only, streaming verification of checksums, unlisted/stray files, CR bytes, review verdict, attestations, Attack/Defend, and Synthesizer bindings |
| `sealed-ops lint <packet> [--max-bytes 5242880] [--json]` | Pre-seal security scan for secrets/tokens/PEM keys, private IPv4 ranges, absolute home paths, oversized files, and CR bytes (supports inline `sealed-ops: lint-ignore`) |
| `sealed-ops status <root> [--ledger <path>] [--json|--md]` | One-shot fleet view of every packet (stage, verdict, roles, age, blockers, next step) plus ledger head — also feeds the landing page dashboard |
| `sealed-ops report <ledger> [--since YYYY-MM-DD] [--packets <root>] [--json|--md]` | Effectiveness metrics from the ledger: first-pass gate rate, review rejection rate, reviewer-catch rate, attack findings by severity, median prereg-to-close time, reopen count |
| `sealed-ops ledger-append <ledger> --job-id <id> --owner <role> --status <st>` | Append one locked, hash-chained row (`PREV_SHA256` -> `ROW_SHA256`) with precondition and forbidden-pattern checks |
| `sealed-ops ledger-verify <ledger> [--expected-head <sha256>]` | Strictly read-only chain integrity check from genesis to head |
| `sealed-ops rulings-index <ledger> [--queue <tsv>] [--fail-on-findings]` | Extract active human rulings and audit queues for duplicates, staleness, and already-closed items |

---

## Optional Trigger-Gated Synthesizer & Uncertainty Probes (`v0.5.0`)

For high-stakes runs where a declared uncertainty zone, reviewer split, or gate failure occurs, packets can include two optional additive sidecars sealed inside `SHA256SUMS`:

- `UNCERTAINTY_PROBES.md` (`json-uncertainty-probes`): paired `weaken` + `strengthen` boundary probes verifying whether a reviewer resists planted false-pass and false-fail framings.
- `SYNTHESIZER.md` (`json-synthesizer`): a Position-2 antagonistic final arbitrator (`synthesizer != writer`, distinct from `attacker`, `defender`, and by default `reviewer`) that arbitrates the probes and records an advisory verdict. Promotion remains a separate human decision.
- **Retry-on-Truncation Guard** *(derived from an observed failure, not yet re-tested)*: if a reasoning model hits `finish_reason == "length"` before emitting JSON, the outcome is classified as `parse_status: "INFRA_TRUNCATION"` / `verdict: "UNSCORED"` — never a silent pass or fail — and logged in `retries[]`.

> **Early findings (small sample, 3 targets per arm — illustrative, not a general benchmark):**
> - Trigger-gated antagonistic review added **0 s** on clean passes (activates only on declared uncertainty zones, reviewer splits, or gate failures).
> - The Position-2 synthesizer caught **3 of 3** seeded defects with **0 false alarms**.
> - Pairing weaken + strengthen probes in a single call ran **~5.3× faster** than separate calls.
> - Low output-token caps (e.g. 900 tokens on reasoning models) caused **3 of 3** truncation false alarms before the `INFRA_TRUNCATION` guard was introduced.

See the sealed worked example in [`examples/attack-defend-synthesis/`](examples/attack-defend-synthesis/) and templates in [`docs/TEMPLATES/`](docs/TEMPLATES/).

---

## Drop-In `AGENTS.md` Snippet

Copy this into your repository's `AGENTS.md` (or agent system prompt) to wire `sealed-ops` into any CLI coding agent or CI runner:

```markdown
## Deliverable & Governance Protocol (sealed-ops)
- Never edit `PREREG.md` gates after results exist; start a new versioned packet instead.
- Never self-review: `worker-agent` != `reviewer-agent`, and for Attack/Defend, `worker-agent` != `attacker-agent` != `defender-agent`.
- Run `sealed-ops next <packet>` whenever unsure of the next step.
- Required sequence:
  1. `sealed-ops init <packet> --role worker` -> `sealed-ops prereg <packet>/PREREG.md --ledger LANE-LEDGER.md --job-id <ID>-PREREG --owner worker-agent`
  2. Produce raw, unrounded `METRICS.json` and `RESULT.md` (header: `REVIEW_ONLY / DERIVED_NOT_ACCEPTED`).
  3. Independent reviewer runs `sealed-ops review-gate --metrics ... --gates ... --writer worker-agent --reviewer reviewer-agent --out <packet>/REVIEW.md`.
  4. Optional Attack/Defend: `ATTACK.md` binds `METRICS.json` + `PREREG.md` -> `DEFEND.md` binds `ATTACK.md` + local evidence -> `sealed-ops defend-check <packet> --json`. If a fix changes `METRICS.json`, re-run `review-gate` and a fresh `ATTACK.md`. Never use `accepted-risk` on `high`/`critical` findings without a human ruling ID.
  5. Optional trigger-gated Synthesizer (only on `uncertainty_zone`, `reviewer_split`, or `gate_fail`): `UNCERTAINTY_PROBES.md` + `SYNTHESIZER.md` -> `sealed-ops synthesis-check <packet> --json`.
  6. `sealed-ops lint <packet>` -> `sealed-ops seal <packet>` -> `sealed-ops verify <packet> --require-review-only --require-verdict PASS [--require-defend] [--require-synthesis]`.
- Only a human promotes a verified packet by logging the closing row on `LANE-LEDGER.md`.
```

---

## When to Use `sealed-ops` (vs. Adjacent Tools)

| Need | Best-fit tool | How `sealed-ops` complements it |
| --- | --- | --- |
| Software supply-chain signing | Sigstore / Cosign / SLSA | `sealed-ops` governs *agent research, ops, and evaluation packets* before release, and emits standard in-toto v1 + OpenSSH attestations |
| LLM tracing & observability | Langfuse / Phoenix / OTel | Observability logs what happened; `sealed-ops` *blocks promotion* when gates, hashes, or role separation fail |
| Dataset & model versioning | DVC / MLflow / LakeFS | Pin large external inputs via `--pinned-inputs` while `sealed-ops` seals the decision packet and review trail |
| CI/CD pipelines | GitHub Actions / Buildkite | Run `sealed-ops verify --require-review-only --require-verdict PASS` as a single zero-dependency CI audit step |

---

## Threat Model (Summary)

`sealed-ops` defends against accidental and adversarial agent failure modes: post-hoc gate moving (`prereg` hash commitment), self-review and verdict inflation (`review-gate`, `defend-check`, `synthesis-check`), silent artifact tampering (`seal` / `verify` LF-only SHA-256 manifests), secret/PII leakage (`lint` + ledger forbidden-pattern checks), history rewrites (hash-chained `LANE-LEDGER.md`), and truncated reasoning masquerading as pass/fail (`INFRA_TRUNCATION`). Full details in [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md).

---

## Origin in Production Agentic Ops

`sealed-ops` grew out of recurring multi-agent production failure modes: agents editing acceptance thresholds after seeing metrics, rounding 0.004 down to 0 to pass a gate, self-approving candidate outputs, leaking private IPs or tokens into logs, silently truncating reasoning JSON under tight token caps, and rewriting markdown ledgers. Each command encodes one deterministic, fail-closed countermeasure with zero external dependencies.

---

## Quick Demo (Quarterly Sales ETL)

```bash
# Python stdlib reference:
bash examples/etl-release-pipeline/run_demo.sh

# Compiled Go binary:
(cd go && go build -o /tmp/sealed-ops ./cmd/sealed-ops)
SEALED_OPS_BIN=/tmp/sealed-ops bash examples/etl-release-pipeline/run_demo.sh
```

---

## Docs & Repo Map

- `src/sealed_ops/` — Python 3.10+ stdlib implementation
- `go/` — Go 1.22+ zero-dependency single-binary implementation
- `schemas/` — Draft 2020-12 JSON Schemas (`gates`, `metrics`, `pinned`, `attack`, `defend`, `uncertainty-probes`, `synthesizer`)
- `docs/` — [`PACKET-SPEC.md`](docs/PACKET-SPEC.md), [`GOVERNANCE-PLAYBOOK.md`](docs/GOVERNANCE-PLAYBOOK.md), [`THREAT-MODEL.md`](docs/THREAT-MODEL.md), [`TEMPLATES/`](docs/TEMPLATES/)
- `examples/` — [`etl-release-pipeline/`](examples/etl-release-pipeline/), [`attack-defend/`](examples/attack-defend/), [`attack-defend-synthesis/`](examples/attack-defend-synthesis/), [`ci/verify-packet.yml`](examples/ci/verify-packet.yml)
- `site/` — Static landing page and interactive 3D glass Ops Dashboard (published via GitHub Pages)
- `tests/` — Unit, schema conformance, and Go <-> Python parity suites
