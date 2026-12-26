# Changelog

All notable changes to `sealed-ops` are documented here.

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
- The drop-in `AGENTS.md` / `CLAUDE.md` snippet now names Grok, Claude Code, Cursor, Codex, or any CLI agent.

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
