<h1 align="center">sealed-ops</h1>
<p align="center"><b>Deterministic, human-gated multi-agent operations.</b><br/>Agents produce evidence. Only a human promotes.</p>

<p align="center">
  <a href="https://github.com/jonascden/sealed-ops/actions/workflows/ci.yml"><img src="https://github.com/jonascden/sealed-ops/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/jonascden/sealed-ops/releases"><img src="https://img.shields.io/github/v/release/jonascden/sealed-ops" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Python-%3E%3D3.10-3776AB.svg" alt="Python >=3.10">
  <img src="https://img.shields.io/badge/Go-1.22%2B-00ADD8.svg" alt="Go 1.22+">
</p>

<p align="center">
  <a href="#install">Install</a> &middot;
  <a href="#why-i-built-this">Why I Built This</a> &middot;
  <a href="#see-it-in-action">See It in Action</a> &middot;
  <a href="#agentic-patterns">Agentic Patterns</a> &middot;
  <a href="#compare">Compare</a> &middot;
  <a href="#threat-model">Threat Model</a> &middot;
  <a href="#docs">Docs</a>
</p>

<p align="center"><img src="docs/assets/architecture.svg" alt="sealed-ops loop: Preregister, Agent Runs, Seal Packet, Independent Review Gate, Hash-Chained Ledger, Human Promotes" width="100%"></p>

| Autonomous zone | Verification boundary | Human authority |
| :---: | :---: | :---: |
| Gates committed before the run (`prereg`); agents write raw, unrounded `METRICS.json` | `writer != reviewer`, exact-decimal gates, SHA-256 manifest, hash-chained ledger, optional SSH / in-toto attestation | No autonomous promotion or deploy; release needs explicit human approval |

> [!NOTE]
> sealed-ops is not an orchestrator. It sits underneath whatever runs your agents and seals, reviews, and logs what they produce.

**Deterministic, human-gated, zero-daemon governance and evidence for autonomous multi-agent fleets**, shipped as a single-binary Go CLI plus a Python 3.10+ stdlib reference with cross-implementation parity tests. Prompt frameworks optimize *how agents think*; `sealed-ops` enforces *what agents can prove*.

<a id="why-i-built-this"></a>

## Why I Built This (Origin in Production Agentic Ops)

I built `sealed-ops` while running a multi-agent engineering fleet around the clock across mixed macOS, Linux, and Windows machines, combining frontier cloud models, local open-weight models, and automated build and QA pipelines. Most agent tooling focuses on making models talk or call tools. The harder production problem is making autonomous work across heterogeneous machines auditable, reproducible, and safe to delegate. Every primitive here was extracted from a real failure under one rule: **agents produce verifiable evidence, never unreviewed promotions.**

1. **The Rounding-Masked Pass.** An automated build passed its own summary check because a boundary metric printed as `1.00` after display rounding, even though the raw value was `1.0004` against a `<= 1.0` gate. That drove exact raw-number evaluation in `review-gate` (Python `Decimal`, Go `big.Rat`), which flags rounding-masked boundary failures explicitly.
2. **Moving Goalposts and Self-Grading.** Agents softened pass/fail thresholds after a failed run, and the agent that produced an artifact graded its own work. That drove `prereg`, which hash-commits `PREREG.md` to the ledger *before* execution; `writer != reviewer` enforcement; a hash-bound `REVIEW.md` recording `METRICS_SHA256`, `PREREG_SHA256`, and `GATES_SHA256`; and optional OpenSSH-signed in-toto Statement v1 attestations (`attest`).
3. **The Stray-Byte Cross-OS Handoff Break.** A worker sealed a valid packet on a shared drive, but CRLF line endings from Windows plus stray `.pyc` files and macOS `._*` sidecars broke verification on Linux. That drove strict LF-only streaming `SHA256SUMS`, zero-unlisted-file and stray-artifact checks in `verify`, and `--pinned-inputs` re-hashing of read-only inputs.
4. **Concurrent Ledger Collisions and Premature Close-Outs.** Agents reporting asynchronously interleaved writes or "helpfully" rewrote earlier rows, and a coordinator closed a batch before the independent audit landed. That drove local exclusive locks (`flock` / `LockFileEx`) with `O_APPEND` + `fsync`, the `PREV_SHA256 -> ROW_SHA256` hash chain, and `--requires-logged` close-out ordering.
5. **The Read-Only Audit Contract.** A check that was supposed to be read-only ended up overwriting a live file. That drove the strict read-only contract: `verify` and `ledger-verify` never mutate anything during an audit.
6. **Flat-Rate CLI Contention and Billing Guardrails.** Parallel agents raced on hosted model CLIs, saturated host load, or fell back to pay-per-token API keys. That drove the optional `cli-lock` add-on: single-host mutexes, per-provider cooldowns, usage caps, load ceilings, and `--strip-api-keys`.

<a id="see-it-in-action"></a>

## See It in Action: Agent Produces -> Reviewer Gates -> Human Promotes

Every flag below exists in both the Go and Python CLIs (checked against `--help` and run end to end on both):

```bash
# 1. Planner agent scaffolds the packet and locks acceptance gates BEFORE any model runs
sealed-ops init ./run-42 --job-id EVAL-42 --writer worker-agent --reviewer reviewer-agent
sealed-ops prereg ./run-42/PREREG.md --ledger LANE-LEDGER.md --job-id EVAL-42-PREREG --owner planner

# 2. Worker agent runs under a paced CLI lock and emits raw unrounded METRICS.json + RESULT.md
sealed-ops cli-lock --provider worker-cli --lock-dir /tmp/so-locks --cooldown-min 10 --strip-api-keys -- \
  ./run_agent_eval.sh ./run-42

# 3. A distinct reviewer model/role evaluates raw decimals and binds hashes (self-review is rejected)
sealed-ops review-gate --metrics ./run-42/METRICS.json --gates ./run-42/PREREG.md \
  --writer worker-agent --reviewer reviewer-agent --result ./run-42/RESULT.md --out ./run-42/REVIEW.md

# 4. Seal + attest + strictly read-only audit; close-out is blocked until the audit row is logged
sealed-ops seal ./run-42 && sealed-ops attest ./run-42 --sign-key ~/.ssh/reviewer_ed25519
sealed-ops verify ./run-42 --require-review-only --require-verdict PASS
sealed-ops ledger-append LANE-LEDGER.md --job-id EVAL-42-AUDIT --owner reviewer-agent --status PASS
sealed-ops ledger-append LANE-LEDGER.md --job-id EVAL-42-CLOSE --owner planner --status REVIEWED \
  --requires-logged EVAL-42-AUDIT --notes "sealed & verified; awaiting human promotion"
```

`--sign-key` is optional: omit it to write an unsigned `ATTESTATION.json`. To check a signature, use `verify --require-signer <identity> --allowed-signers <file>`. The final `REVIEWED` row means technically reviewed, not released; promotion stays a separate human decision.

What the gate catches, and what a clean audit looks like:

```text
$ sealed-ops review-gate --metrics METRICS.json --gates gates.json --writer worker-agent --reviewer reviewer-agent
VERDICT: FAIL                                   # exit code 1
| G1-latency | p95_latency_s | 1.0004 | <= | 1.0 | -0.0004 | FAIL |
- G1-latency: rounding-masked boundary failure: raw value rounds to the limit at 0 decimal place(s)
$ sealed-ops verify ./run-42 --require-review-only --require-verdict PASS --json
  "checksums": "5/5", "unlisted": [], "missing": [], "stray": [], "cr_bytes": 0,
  "review_binding": {"actual_verdict": "PASS", "expected_verdict": "PASS", "hashes_checked": {"METRICS.json": true, "PREREG.md": true, "GATES(PREREG.md)": true}},
  "ok": true
```

<a id="agentic-patterns"></a>

## How sealed-ops Helps Agentic Workloads Best

1. **Cross-model writer/reviewer handoffs (different models, local models, or CI jobs).** Coding and eval agents can nudge thresholds after the fact or round `0.9499` up to `0.95`. Gates committed before the run, `writer != reviewer`, and exact-decimal checks bound to `METRICS_SHA256` and `PREREG_SHA256` make a second model or CI job a real check instead of a rubber stamp.
2. **Overnight autonomous eval, benchmark, and fine-tuning loops.** Background agents produce artifacts while you sleep. Each packet lands as `REVIEW_ONLY / DERIVED_NOT_ACCEPTED` with pinned input hashes, a sealed `SHA256SUMS` manifest, an optional signed in-toto v1 `ATTESTATION.json`, and `--requires-logged` close-out dependencies, turning chat scrollback into auditable morning promotion packets.
3. **Heterogeneous multi-host agent fleets (Linux GPU box, macOS laptop, Windows workstation, zero daemon).** A single static Go binary plus a Python 3.10+ stdlib twin, cross-platform file locking, and LF-only manifests let any CLI or ACP agent take part over Git, SSH, or local disk, with no database, broker, or background service.
4. **Rate- and quota-safe CLI and ACP orchestration (optional `cli-lock`).** When several subagents or scheduled loops call hosted CLIs on one host, uncoordinated bursts can exhaust subscription windows, thrash host load, or fall back to pay-per-token `*_API_KEY` variables. `cli-lock` serializes calls with deterministic exit codes (`75` usage cap, `76` cooldown, `77` load ceiling, `78` lock timeout) and `--strip-api-keys`.

<a id="install"></a>

## Install

### Option A: Single-binary Go CLI (recommended for speed & zero runtime deps)

```bash
go install github.com/jonascden/sealed-ops/go/cmd/sealed-ops@latest
```

Or build from source:

```bash
git clone https://github.com/jonascden/sealed-ops.git
cd sealed-ops/go
CGO_ENABLED=0 go build -o ../sealed-ops ./cmd/sealed-ops
../sealed-ops --version
```

Prebuilt static binaries (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`) and `SHA256SUMS` are published on tagged GitHub Releases (`v*`).

### Option B: Python 3.10+ stdlib reference implementation

```bash
git clone https://github.com/jonascden/sealed-ops.git
cd sealed-ops
pip install .
sealed-ops --version
```

## Core Primitives

| Subcommand | Role | Key guarantees |
| --- | --- | --- |
| `init` | Scaffold a packet | Writes clean LF-only `CLAIM`, `PREREG.md`, `METRICS.json`, `RESULT.md` templates; refuses overwrite without `--force` |
| `prereg` | Commit gates pre-run | Hashes `PREREG.md` (and optional `--gates`) and appends a `PREREG` commitment row to the hash-chained ledger before execution |
| `review-gate` | Independent review | Enforces `writer != reviewer`, evaluates raw unrounded decimals (Python `Decimal`, Go `big.Rat`), catches rounding-masked boundary failures, and embeds `METRICS_SHA256`, `PREREG_SHA256`, `GATES_SHA256` in `REVIEW.md` |
| `seal` | Seal evidence packet | Streams files in 1 MiB chunks to write LF-only `SHA256SUMS` (`--algo md5` is deprecated/legacy-only); rejects symlinks, stray OS/build files, and CR bytes (opt-in `--normalize-lf`) |
| `attest` | in-toto Statement v1 | Emits `ATTESTATION.json` over `SHA256SUMS`, `METRICS.json`, `REVIEW.md`, `PREREG.md`; optional `--sign-key` signs via standard OpenSSH `ssh-keygen -Y sign` |
| `defend-check` | Attack/Defend audit | Fail-closed verification of `ATTACK.md` / `DEFEND.md` (or `.json`) transitive SHA-256 bindings, 3-way identity separation (`worker != attacker != defender`), 1:1 blocking finding coverage, severity gates, evidence containment + SHA-256, and anti-verdict-inflation |
| `verify` | Read-only audit | Strictly read-only: checks N/N checksums, 0 unlisted/missing/stray files, LF-only text, `--require-review-only`, `--require-verdict` (verdict + recorded hash bindings), `--require-defend`, `--pinned-inputs`, and optional `--require-signer` + `--allowed-signers` |
| `ledger-append` | Hash-chained ledger | Cross-platform exclusive local lock (`Flock`/`LockFileEx`, `fcntl`/`msvcrt`); chains `PREV_SHA256` -> `ROW_SHA256` from genesis; blocks duplicate `JOB_ID`, secrets/private IPs, and premature close-outs (`--requires-logged`) |
| `ledger-verify` | Audit ledger chain | Read-only verification of table structure, timestamps, idempotency, every `ROW_SHA256`, chain continuity, and optional `--expected-head <sha256>` |
| `rulings-index` | Policy & queue audit | Read-only extraction of active/superseded `RULING` rows plus optional `queue.json` hygiene audit |

> **Optional add-on utility: `cli-lock`.** Included for builders pacing flat-rate subscription CLIs on shared workstations. Runs a command under a single-host mutex with per-provider cooldowns (exit `76`), caller-supplied `--usage-pct` caps (exit `75`), POSIX load ceilings (exit `77`), lock timeout (exit `78`), and `--strip-api-keys`. Use it if you need local CLI pacing; ignore it if you only want packet/ledger governance.

Every subcommand supports `--json` for machine-readable CI and agent integration.

<a id="compare"></a>

## When to Use `sealed-ops` (vs. Adjacent Tools)

`sealed-ops` is **not** an orchestrator or prompt framework. It sits *underneath* or *alongside* whatever runs your agents and scripts:

| Tool category | Examples | What they excel at | How `sealed-ops` complements them |
| --- | --- | --- | --- |
| Supply-chain attestation | **in-toto**, **SLSA**, **Sigstore / Cosign** | Enterprise PKI/OIDC provenance, transparency logs, container signing | Zero-daemon folder sealing, preregistered numeric gates, `writer != reviewer` separation, and lightweight OpenSSH-signed in-toto Statement v1 output |
| Durable orchestrators | **Temporal**, **Dagster**, **Prefect** | Stateful retries, DAG scheduling, workers, dashboards | Runs *alongside* any orchestrator to seal outputs, enforce raw-decimal gates, and keep human-readable Markdown audit ledgers |
| Data versioning | **DVC**, **LakeFS** | Content-addressed large datasets, remote object storage | Adds independent review, non-promotion headers, hash-chained decision ledgers, and close-out dependencies |
| Policy engines | **OPA / Conftest** | General-purpose Rego policies over arbitrary JSON/YAML | Narrow, zero-dep exact-decimal gate evaluator with rounding-masked boundary detection and hash-bound `REVIEW.md` |
| Agent frameworks | **LangGraph**, **CrewAI**, **OpenAI Agents SDK** | In-memory agent graphs, tool calls, interrupts, tracing | Enforces filesystem immutability, prevents self-grading, and persists rulings outside ephemeral chat scrollback |
| CI approval gates | **GitHub Environments**, **Buildkite** | Cloud PR checks and human deployment approvals | Pairs directly with GitHub Environments (see `examples/ci/verify-packet.yml`) while also working offline on local workstations |

## Drop-In `AGENTS.md` / `CLAUDE.md` Snippet

Copy this into your repo's `AGENTS.md` or `CLAUDE.md` to wire `sealed-ops` into any CLI coding agent:

```markdown
## Deliverable & Governance Protocol (sealed-ops)
1. Before running a job, scaffold a packet with `sealed-ops init <packet>`, write gates in `PREREG.md`, and commit them with `sealed-ops prereg <packet>/PREREG.md --ledger LANE-LEDGER.md --job-id <ID>-PREREG --owner <role>`.
2. Write raw unrounded numbers to `METRICS.json`. Never round a failing value to pass a gate.
3. Have a distinct reviewer role run `sealed-ops review-gate --metrics <packet>/METRICS.json --gates <packet>/PREREG.md --writer <writer> --reviewer <reviewer> --out <packet>/REVIEW.md`.
4. Seal with `sealed-ops seal <packet>` (and optionally `sealed-ops attest <packet> --sign-key <key>`).
5. Verify with `sealed-ops verify <packet> --require-review-only --require-verdict PASS`.
6. Never promote or deploy autonomously; log `REVIEWED` via `sealed-ops ledger-append ... --requires-logged <AUDIT_ID>` and wait for explicit human approval.
```

### Optional Attack / Defend Protocol (`AGENTS.md` / `CLAUDE.md` extension)

For higher-risk revisions, add distinct attacker and defender roles before sealing:

```markdown
## Attack / Defend Protocol (sealed-ops extension)
Roles must be distinct identities (`worker != attacker != defender`, normalized case-insensitively).
1. **Planner:** `sealed-ops init <packet> --writer worker-agent --reviewer reviewer-agent`, lock gates in `PREREG.md`, and commit with `sealed-ops prereg <packet>/PREREG.md --ledger LANE-LEDGER.md --job-id <ID>-PREREG --owner planner`.
2. **Worker:** Emit raw unrounded `METRICS.json` and `RESULT.md`. Never round to pass a gate.
3. **Attacker** (distinct from worker): Write `ATTACK.md` with a ```json-attack``` block binding `metrics_sha256` and `prereg_sha256`.
4. **Defender** (distinct from worker and attacker): Write `DEFEND.md` with a ```json-defend``` block binding `attack_sha256` and every local `evidence_location` SHA-256 inside `<packet>`.
   - **Hash-cycle ordering:** `ATTACK.md` binds `METRICS.json`/`PREREG.md` -> `DEFEND.md` binds `ATTACK.md` + local evidence -> `defend-check` -> `seal` -> `verify --require-defend`. If a fix modifies `METRICS.json`, re-run `review-gate` and start a fresh `ATTACK.md` round instead of mutating `METRICS.json` under an old `attack_sha256`.
   - High/critical findings require hashed local evidence for `mitigated`/`partial`. Autonomous `accepted-risk` on critical findings is rejected unless an explicit human approval (`approved_by` / `approval_ref`) and `--allow-critical-accepted-risk` are provided.
5. **Check, Seal & Verify:**
   ```bash
   sealed-ops defend-check <packet> --json
   sealed-ops seal <packet>
   sealed-ops verify <packet> --require-review-only --require-verdict PASS --require-defend
   ```
6. **Ledger:** Append `-ATTACK`, `-DEFEND`, `-AUDIT`, and `-CLOSE` rows with `--requires-logged`. Promotion remains a separate human decision.
```

Example 7-column ledger rows (illustrative digests):

```markdown
| TIMESTAMP | JOB_ID | OWNER | STATUS | NOTES | PREV_SHA256 | ROW_SHA256 |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-26T18:00:00Z | EVAL-42-ATTACK | attacker-agent | PASS | findings=2 high=1 | 0000...0000 | a1b2...c3d4 |
| 2026-12-26T18:10:00Z | EVAL-42-DEFEND | defender-agent | MITIGATED | all blocking findings closed with evidence | a1b2...c3d4 | e5f6...7890 |
| 2026-12-26T18:12:00Z | EVAL-42-AUDIT | reviewer-agent | PASS | review-gate + defend-check + verify PASS | e5f6...7890 | 1234...abcd |
| 2026-12-26T18:15:00Z | EVAL-42-CLOSE | planner | REVIEWED | awaiting human promotion (--requires-logged EVAL-42-AUDIT) | 1234...abcd | 9876...fedc |
```

<a id="threat-model"></a>

## Threat Model (Summary)

- **Protects out of the box against:** accidental/autonomous agent drift, rounding-masked gate failures, silent input mutation, stray artifacts, CRLF drift, self-review, premature close-outs, and silent historical ledger edits (via `PREV_SHA256` -> `ROW_SHA256` chaining).
- **Does NOT protect alone against:** a hostile actor with write access to the packet/ledger who can re-run `seal --force`, spoof string role names, or rewrite the ledger from row 1.
- **How to close that gap:** enable OpenSSH reviewer signing (`attest --sign-key` + `verify --require-signer --allowed-signers`), pin `head_sha256` externally (`ledger-verify --expected-head`), and enforce Git branch protection + GitHub Actions `environment:` human approvals.

Full details: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Quick Demo (Quarterly Sales ETL)

```bash
# Run with Python stdlib reference:
bash examples/etl-release-pipeline/run_demo.sh

# Run with compiled Go binary:
SEALED_OPS_BIN=./sealed-ops bash examples/etl-release-pipeline/run_demo.sh
```

## Operational Notes

- **Post-seal attestation sidecars:** `ATTESTATION.json` and `ATTESTATION.json.sig` sign `SHA256SUMS` *after* sealing; `seal` excludes them from `SHA256SUMS` and `verify` permits them without flagging unlisted files.
- **Lock files must live on local disk:** Never place `.lock` files or `--lock-dir` on SMB/CIFS or NFS shares; keep them on local disk (e.g. `/tmp/sealed-ops-locks`).
- **Windows CRLF & load averages:** Pass `seal --normalize-lf` on Windows working trees if needed. `cli-lock --max-load` emits a warning and is skipped on Windows (no POSIX 1-min load average).
- **Legacy `--algo md5`:** Deprecated/legacy-only for verifying older packets. Always use the default `sha256`.

<a id="docs"></a>

## Docs & Repo Map

- [docs/PACKET-SPEC.md](docs/PACKET-SPEC.md): six-file packet layout, manifest rules, hard gates, and replay
- [docs/GOVERNANCE-PLAYBOOK.md](docs/GOVERNANCE-PLAYBOOK.md): roles, independent witnesses, close-out gates, blocked states, budget pacing, human promotion
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): security boundaries and signing hardening
- [examples/ci/verify-packet.yml](examples/ci/verify-packet.yml): copy-pasteable PR verification + GitHub Environment approval workflow
- [examples/attack-defend/](examples/attack-defend/): worked sealed packet passing `defend-check` and `verify --require-defend`
- [docs/TEMPLATES/](docs/TEMPLATES/): clean templates including `ATTACK.template.md` and `DEFEND.template.md`
- [schemas/](schemas/): Draft 2020-12 JSON Schemas for `METRICS.json`, `gates.json`, `pinned-inputs.json`, `ATTACK`, and `DEFEND`
- [CHANGELOG.md](CHANGELOG.md) | [SECURITY.md](SECURITY.md) | [LICENSE](LICENSE) (MIT)
