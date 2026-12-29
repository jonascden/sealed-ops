# Changelog

All notable changes to `sealed-ops` are documented here.

## [0.5.0] - 2026-12-28

### Added
- **Operator toolsets (full Go + Python parity):**
  - `sealed-ops status <root> [--ledger <path>] [--json|--md]`: one-shot fleet view across packets (stage, verdict, roles, age, blockers, next step) plus optional ledger chain state.
  - `sealed-ops report <ledger> [--since <UTC date>] [--packets <root>] [--json|--md]`: effectiveness metrics from the ledger (rows by status/owner, first-pass gate rate, review rejection rate, attack findings by severity, median prereg-to-close time, reopen count, reviewer-catch rate) with documented definitions and explicit `null` when not derivable.
  - `sealed-ops lint <packet> [--max-bytes 5242880] [--json]`: pre-seal security lint for secrets/tokens/PEM keys, private IPv4 ranges, absolute home paths, oversized files, and CR bytes (supports inline `sealed-ops: lint-ignore`).
  - `sealed-ops next <packet> [--json]`: deterministic single next command with pre-filled flags.
  - `sealed-ops init --role worker|reviewer|attacker|defender|synthesizer`: adds a role-scoped `ROLE.md` contract stating what the role may write and must never touch.
- **Trigger-gated Synthesizer + Uncertainty-Probes contract (`synthesis-check` + `verify --require-synthesis`):**
  - Added Draft 2020-12 schemas `schemas/uncertainty-probes.schema.json` and `schemas/synthesizer.schema.json` (`additionalProperties: false`).
  - Implemented `synthesis-check` and opt-in `verify --require-synthesis` in both Go and Python: paired `weaken` + `strengthen` probes, trigger-gated activation, Position-2 antagonistic arbitrator independence (`synthesizer != writer/worker/attacker/defender`, and distinct from `reviewer` by default), transitive SHA-256 bindings, timestamp monotonicity, Retry-on-Truncation Guard (`finish_reason == "length"` -> `INFRA_TRUNCATION` / `UNSCORED`), and calibration-leg rules.
  - Added templates `docs/TEMPLATES/UNCERTAINTY_PROBES.template.md`, `docs/TEMPLATES/SYNTHESIZER.template.md`, and sealed worked example `examples/attack-defend-synthesis/`.
- **Static Landing Page & Ops Dashboard (`site/`):** Dark-glass 3D CSS dashboard with static SVG fallbacks, client-side `status --json` / `report --json` file loader, sample feeds generated from repo examples, and `.github/workflows/pages.yml` for GitHub Pages deployment.

### Changed
- Restructured `README.md` into a 60-second quick start, three operator toolsets (Plan & Run, Review & Defend, Audit), and one consolidated vendor-neutral `AGENTS.md` snippet.
- Updated `docs/PACKET-SPEC.md`, `docs/GOVERNANCE-PLAYBOOK.md`, and `docs/THREAT-MODEL.md` for v0.5.0.

## [0.4.0] - 2026-12-26

### Added
- **Attack/Defend revision-control extension (`defend-check`):** New subcommand in both Go and Python with 100% behavioral and JSON parity. Validates fenced `json-attack` / `json-defend` Markdown blocks (or standalone `.json`), enforces strict duplicate-key rejection, transitive SHA-256 bindings (`ATTACK`, `METRICS.json`, `PREREG.md`, `evidence_bindings`), 3-way identity separation (`worker != attacker != defender`), timestamp monotonicity (`DEFEND >= ATTACK`), 1:1 blocking finding coverage (`--fail-on`, `--strict`), severity disposition gates (`--allow-critical-accepted-risk`), packet-contained evidence SHA-256 verification (blocking path traversal, symlinks, and self-citation), and anti-verdict-inflation checks.
- **Opt-in `verify --require-defend`:** Integrates `defend-check` directly into read-only `sealed-ops verify` (recording `defend_binding` in `verify --json`) while keeping existing packets 100% backward-compatible.
- **Draft 2020-12 Schemas:** Added `schemas/attack.schema.json` and `schemas/defend.schema.json` (`additionalProperties: false`).
- **Templates, worked example, and docs:** Added `docs/TEMPLATES/ATTACK.template.md`, `docs/TEMPLATES/DEFEND.template.md`, sealed worked example `examples/attack-defend/`, and Attack/Defend documentation in `README.md`, `docs/PACKET-SPEC.md`, `docs/GOVERNANCE-PLAYBOOK.md`, and `docs/THREAT-MODEL.md`.

## [0.3.3] - 2026-12-26

### Fixed
- Pass `os.O_BINARY` (when present) to `os.open()` in `packet.py`, `ledger.py`, `cli_lock.py`, and `filelock.py` so Python writes strict LF-only bytes on Windows without C-runtime CRLF translation.
- Enforce `newline="\n"` on test fixture writes and scope `ci.yml` push triggers to `main`.

## [0.3.2] - 2026-12-26

### Fixed
- Use `git clone` object-format auto-negotiation in `.github/workflows/ci.yml` and `.github/workflows/release.yml` so GitHub Actions checks out SHA-256 Git repositories cleanly across Linux, macOS, and Windows.

## [0.3.1] - 2026-12-26

### Added
- **Showcase README:** Centered hero, badges, quick navigation, and the architecture diagram (`docs/assets/architecture.svg`), followed by "Why I Built This" with the production failure modes behind each primitive, a verified end-to-end "Agent Produces -> Reviewer Gates -> Human Promotes" CLI loop with sample output, and four agentic workload patterns.
- **Governance patterns:** `docs/GOVERNANCE-PLAYBOOK.md` documents independent-witness evidence binding, non-compensable hard gates with frozen failures, `BLOCKED_PERMISSION` (`scope_unknown`) and structured `unblock_condition` on `FAIL` rows, a live `rulings-index` re-check before replaying parked jobs, atomic `(task, attempt)` pre-dispatch budget reservation with billing-safe failover, and staleness heartbeats, minimal-state handoffs, and local-first offload.
- **Packet spec:** `docs/PACKET-SPEC.md` documents hard gates, the pinned grader, and the distinction between replay and fresh re-evaluation.
- **Schema:** `schemas/metrics.schema.json` accepts an optional `grader_version` string.

### Changed
- Added a drop-in `AGENTS.md` / `CLAUDE.md` snippet for wiring `sealed-ops` into any CLI coding agent.

## [0.3.0] - 2026-12-26

### Added
- **Hash-chained ledger (`PREV_SHA256`, `ROW_SHA256`):** Every ledger row now chains from the prior row's `ROW_SHA256` (genesis: 64 zeros). `ledger-verify` validates chain continuity and supports `--expected-head <sha256>`.
- **Pre-registration commitment (`prereg`):** New subcommand hashing `PREREG.md` (and optional `--gates`) into a `PREREG` ledger row before execution.
- **Hash-bound reviews & verdict checks:** `review-gate` embeds `METRICS_SHA256`, `PREREG_SHA256`, and `GATES_SHA256` in `REVIEW.md`; `verify --require-verdict <VERDICT>` enforces verdict and file hash bindings.
- **Optional OpenSSH signing & in-toto Statement v1 attestations:** New `attest` subcommand (`--sign-key`) and `verify --require-signer --allowed-signers` using standard `ssh-keygen -Y` with zero external dependencies.
- **Full-OS Go CI & tag-triggered Release pipeline:** Go + parity tests now run on Linux, macOS, and Windows in CI; `.github/workflows/release.yml` publishes static binaries + `SHA256SUMS` on `v*` tags.
- **Trust & adoption docs:** Added `docs/THREAT-MODEL.md`, `SECURITY.md`, `CHANGELOG.md`, comparison table, and copy-pasteable `AGENTS.md` / `CLAUDE.md` snippet in `README.md`.
- **Schema conformance tests:** Pure-stdlib tests validating example JSON files and CLI `--json` outputs against `schemas/*.schema.json`.

### Fixed
- **Python 3.10/3.11 syntax compatibility:** Removed backslash expressions inside f-strings in `packet.py` and `ledger.py`.
- **Huge-decimal rounding guard:** Prevented `decimal.InvalidOperation` in `_rounding_masked` (Python) and bounded magnitude in `roundingMasked` (Go).
- **Go module path & Python package URLs:** Updated `go/go.mod` to `github.com/jonascden/sealed-ops/go` and added `[project.urls]` to `pyproject.toml`.
- **Example CI workflow:** Moved `.github/workflows/verify-packet.example.yml` to `examples/ci/verify-packet.yml` with `nullglob` guards and GitHub Actions `environment: production` human approval.

### Deprecated
- `--algo md5` is marked deprecated/legacy-only in CLI help and docs; use `--algo sha256` (default).

## [0.2.0] - 2026-12-26

### Added
- Zero-dependency single-binary Go CLI (`go/`) with full Go <-> Python parity tests.
- Cross-platform file locking (`fcntl`/`msvcrt` in Python, `Flock`/`LockFileEx` in Go).
- 1 MiB streaming I/O for hashing and CR checks, `SHA256SUMS` default, `init`, `ledger-verify`, `--json`, `--normalize-lf`, and JSON Schemas in `schemas/`.

## [0.1.0] - 2026-12-26

### Added
- Initial Python stdlib reference implementation of Ops-as-Sealed-Packets, append-only ledger, independent review gate, and `cli-lock`.
