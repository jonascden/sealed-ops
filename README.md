# sealed-ops

**Deterministic, human-gated multi-agent operations (Ops-as-Sealed-Packets).**

A zero-daemon, zero-dependency, filesystem-native governance and evidence layer for solo founders and small teams running heterogeneous agents and scripts across Linux, macOS, and Windows. Ships both a **single-binary Go CLI** (`go/`) and a **readable Python 3.10+ stdlib reference implementation** (`src/sealed_ops/`) with cross-implementation parity tests.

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
| `verify` | Read-only audit | Strictly read-only: checks N/N checksums, 0 unlisted/missing/stray files, LF-only text, `--require-review-only`, `--require-verdict` (verdict + recorded hash bindings), `--pinned-inputs`, and optional `--require-signer` + `--allowed-signers` |
| `ledger-append` | Hash-chained ledger | Cross-platform exclusive local lock (`Flock`/`LockFileEx`, `fcntl`/`msvcrt`); chains `PREV_SHA256` -> `ROW_SHA256` from genesis; blocks duplicate `JOB_ID`, secrets/private IPs, and premature close-outs (`--requires-logged`) |
| `ledger-verify` | Audit ledger chain | Read-only verification of table structure, timestamps, idempotency, every `ROW_SHA256`, chain continuity, and optional `--expected-head <sha256>` |
| `rulings-index` | Policy & queue audit | Read-only extraction of active/superseded `RULING` rows plus optional `queue.json` hygiene audit |

> **Optional add-on utility — `cli-lock`:** Included for builders pacing flat-rate subscription CLIs on shared workstations. Runs a command under a single-host mutex with per-provider cooldowns (exit `76`), caller-supplied `--usage-pct` caps (exit `75`), POSIX load ceilings (exit `77`), lock timeout (exit `78`), and `--strip-api-keys`. Use it if you need local CLI pacing; ignore it if you only want packet/ledger governance.

Every subcommand supports `--json` for machine-readable CI and agent integration.

## When to Use `sealed-ops` (vs. Adjacent Tools)

`sealed-ops` is **not** an orchestrator or prompt framework—it sits *underneath* or *alongside* whatever runs your agents and scripts:

| Tool category | Examples | What they excel at | How `sealed-ops` complements them |
| --- | --- | --- | --- |
| Supply-chain attestation | **in-toto**, **SLSA**, **Sigstore / Cosign** | Enterprise PKI/OIDC provenance, transparency logs, container signing | Zero-daemon folder sealing, preregistered numeric gates, `writer != reviewer` separation, and lightweight OpenSSH-signed in-toto Statement v1 output |
| Durable orchestrators | **Temporal**, **Dagster**, **Prefect** | Stateful retries, DAG scheduling, workers, dashboards | Runs *alongside* any orchestrator to seal outputs, enforce raw-decimal gates, and keep human-readable Markdown audit ledgers |
| Data versioning | **DVC**, **LakeFS** | Content-addressed large datasets, remote object storage | Adds independent review, non-promotion headers, hash-chained decision ledgers, and close-out dependencies |
| Policy engines | **OPA / Conftest** | General-purpose Rego policies over arbitrary JSON/YAML | Narrow, zero-dep exact-decimal gate evaluator with rounding-masked boundary detection and hash-bound `REVIEW.md` |
| Agent frameworks | **LangGraph**, **CrewAI**, **OpenAI Agents SDK** | In-memory agent graphs, tool calls, interrupts, tracing | Enforces filesystem immutability, prevents self-grading, and persists rulings outside ephemeral chat scrollback |
| CI approval gates | **GitHub Environments**, **Buildkite** | Cloud PR checks and human deployment approvals | Pairs directly with GitHub Environments (see `examples/ci/verify-packet.yml`) while also working offline on local workstations |

## Drop-In `AGENTS.md` / `CLAUDE.md` Snippet

Copy this into your repo's `AGENTS.md` or `CLAUDE.md` to wire `sealed-ops` into Claude Code, Cursor, or Codex:

```markdown
## Deliverable & Governance Protocol (sealed-ops)
1. Before running a job, scaffold a packet with `sealed-ops init <packet>`, write gates in `PREREG.md`, and commit them with `sealed-ops prereg <packet>/PREREG.md --ledger LANE-LEDGER.md --job-id <ID>-PREREG --owner <role>`.
2. Write raw unrounded numbers to `METRICS.json`. Never round a failing value to pass a gate.
3. Have a distinct reviewer role run `sealed-ops review-gate --metrics <packet>/METRICS.json --gates <packet>/PREREG.md --writer <writer> --reviewer <reviewer> --out <packet>/REVIEW.md`.
4. Seal with `sealed-ops seal <packet>` (and optionally `sealed-ops attest <packet> --sign-key <key>`).
5. Verify with `sealed-ops verify <packet> --require-review-only --require-verdict PASS`.
6. Never promote or deploy autonomously; log `REVIEWED` via `sealed-ops ledger-append ... --requires-logged <AUDIT_ID>` and wait for explicit human approval.
```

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

## Docs & Repo Map

- [docs/PACKET-SPEC.md](docs/PACKET-SPEC.md) — six-file packet layout and manifest rules
- [docs/GOVERNANCE-PLAYBOOK.md](docs/GOVERNANCE-PLAYBOOK.md) — roles, close-out gates, human promotion
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) — security boundaries and signing hardening
- [examples/ci/verify-packet.yml](examples/ci/verify-packet.yml) — copy-pasteable PR verification + GitHub Environment approval workflow
- [schemas/](schemas/) — JSON Schemas for `METRICS.json`, `gates.json`, and `pinned-inputs.json`
- [CHANGELOG.md](CHANGELOG.md) | [SECURITY.md](SECURITY.md) | [LICENSE](LICENSE) (MIT)
