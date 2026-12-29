# Sealed Packet Specification

Version: sealed-ops.packet/v1

A sealed packet is the unit of handoff between agents, machines, and reviewers. It is a directory that, once sealed, is never edited in place.

## 1. Required files

| File | Purpose |
| --- | --- |
| CLAIM | One short statement of what the job claims to have achieved. Should carry the non-promotion header. |
| PREREG.md | Pass/fail gates written before the run. Machine-readable gates live in a fenced json-gates block or in gates_json front matter. See schemas/gates.schema.json. |
| METRICS.json | Raw measurements as a JSON object. Store unrounded values; never pre-round to a gate boundary. See schemas/metrics.schema.json. |
| RESULT.md | The writer's report. Must carry REVIEW_ONLY / DERIVED_NOT_ACCEPTED when review-only mode is required. |
| REVIEW.md | The independent reviewer's structured verdict: PASS, PASS_WITH_NOTES, or FAIL. Must carry the non-promotion header when required. |
| SHA256SUMS | Default manifest of every other file in the packet (64-hex SHA-256). Legacy MD5SUMS is supported via --algo md5. |

Optional subdirectories (for example output/) hold deliverables. Every file inside them is listed in the manifest.

Use sealed-ops init <packet-dir> to scaffold CLAIM, PREREG.md, METRICS.json, and RESULT.md in one command.

## 2. Manifest rules

- One entry per line: 64 lowercase hex SHA-256 characters (or 32 hex for --algo md5), two spaces, POSIX-relative path.
- Sorted by path, UTF-8, LF line endings only, final newline.
- The manifest never lists itself.
- Absolute paths and .. path components are rejected.
- Symlinks are rejected.

Verification reports checksums as matched/listed (for example 6/6) and fails unless every listed file matches.

## 3. Verification checks

sealed-ops verify PACKET performs all of the following strictly read-only, streaming files in 1 MiB chunks:

1. All six required files exist.
2. 0 CR bytes in the manifest and in text files (.md, .json, .txt, .csv, .tsv, .yaml, .yml, .toml, and extensionless files such as CLAIM).
3. Every listed checksum matches.
4. 0 unlisted files: anything present but absent from the manifest fails.
5. 0 missing files: anything listed but absent fails.
6. 0 stray build or OS artifacts: __pycache__ directories, *.pyc, *.pyo, *.tmp, *.swp, *~, ._* resource forks, .DS_Store, Thumbs.db.
7. Optional extension caps, repeatable: --max-ext .bin=0 fails if more than N files end with that extension.
8. With --require-review-only, the header REVIEW_ONLY / DERIVED_NOT_ACCEPTED must appear in RESULT.md and REVIEW.md.
9. With --pinned-inputs, every pinned input is re-hashed and must be UNCHANGED. MUTATED or MISSING fails.

Exit code 0 means PASS; 1 means FAIL. Pass --json for machine-readable output.

## 4. Pinned inputs

Pinned inputs prove that read-only inputs were not modified by the run. Record them before the run. See schemas/pinned.schema.json.

Hash algorithm is inferred per entry from hex length (64 = SHA-256, 32 = MD5).

```json
{"base": "input", "files": {"quarterly_sales.csv": "<64-char sha256 hex>"}}
```

## 5. Immutability, CRLF handling, and corrections

- seal refuses to run if the manifest already exists. --force exists only for drafts that were never handed off.
- seal rejects text files containing CR bytes by default and hints --normalize-lf for Windows users. Normalization is opt-in and never silent.
- Never edit a sealed file. Produce a new packet with a version suffix, for example packet-etl-q3-v2, and record the supersession on the ledger as a -SUPERSEDED row.
- Keep superseded packets. Deleting history breaks the audit trail.

## 6. Non-promotion header

REVIEW_ONLY / DERIVED_NOT_ACCEPTED means the packet is a candidate. Passing verification or review clears technical blockers only. Promotion, release, staging into production, or deployment requires explicit human approval recorded on the ledger.

## 7. Hard gates, pinned grader, and replay

- Gates in `PREREG.md` are **non-compensable hard gates**. `review-gate` evaluates each one against the raw unrounded `METRICS.json` value; any failing gate makes the verdict `FAIL`. A `PASS` verdict from the writer or reviewer is downgraded to `FAIL` when a numeric gate fails, and soft checklist points never offset a failed hard gate.
- `METRICS.json` may carry an optional `grader_version` string naming the versioned grader or rubric that produced the measurements (see `schemas/metrics.schema.json`). The rubric itself lives in the preregistered `PREREG.md`, bound into `REVIEW.md` as `PREREG_SHA256`.
- When a packet's verdict is `FAIL`, freeze its inputs, rubric, and model tag: keep the pinned-input hashes, `PREREG_SHA256`, `grader_version`, and model identifier unchanged.
- **Replay** reproduces a frozen failure with exactly those frozen inputs, rubric, and model tag. **Fresh re-evaluation** uses a changed input, rubric, or model and is a new versioned packet (section 5) with a new `prereg` commitment. The two are recorded separately so a re-evaluation cannot be presented as the original run passing.

## 8. Attack / Defend Artifacts (`ATTACK.md` and `DEFEND.md`)

Packets that undergo adversarial review include two optional, LF-only Markdown (or standalone JSON) files sealed inside `SHA256SUMS`:

- **`ATTACK.md`**: Contains a single fenced ```json-attack``` block conforming to `schemas/attack.schema.json`. It binds the live SHA-256 digests of `METRICS.json` and `PREREG.md` and records structured findings (`id`, `severity`, `target`, `claim`, optional `repro_cmd`).
- **`DEFEND.md`**: Contains a single fenced ```json-defend``` block conforming to `schemas/defend.schema.json`. It binds the exact SHA-256 digest of `ATTACK.md` (`attack_sha256`), responds to `attack_id` (`responds_to`), records dispositions and hashed local evidence paths inside the packet, and declares a verdict (`MITIGATED`, `PARTIAL`, `ACCEPTED-RISK`, or `FAIL`).

Verification rules enforced by `sealed-ops defend-check <packet>` and `sealed-ops verify <packet> --require-defend`:
- Regular non-symlink UTF-8 LF-only files; duplicate JSON keys are rejected in both Go and Python.
- `worker`, `attacker`, and `defender` must be non-empty, non-placeholder, and pairwise distinct (case-insensitive, trimmed).
- `DEFEND.timestamp >= ATTACK.timestamp` (UTC RFC3339 ending in `Z`).
- Local `evidence_location` and `evidence_bindings` paths must resolve strictly inside the packet root (no absolute paths, no `..`, no symlinks) and match their declared SHA-256 digests. Self-citation pointing to `ATTACK.*` or `DEFEND.*` is rejected.

## Optional Sidecars: `UNCERTAINTY_PROBES` & `SYNTHESIZER` (v0.5.0)

- `UNCERTAINTY_PROBES.md` (fenced `json-uncertainty-probes`, schema `schemas/uncertainty-probes.schema.json`) and `SYNTHESIZER.md` (fenced `json-synthesizer`, schema `schemas/synthesizer.schema.json`) are strictly optional additive sidecars.
- When present, both MUST be regular LF-only non-symlink files sealed in `SHA256SUMS`.
- Activation is `trigger-gated` (`uncertainty_zone`, `reviewer_split`, or `gate_fail`). Clean passes omit both files and pay zero overhead.
- `SYNTHESIZER` is fixed at `position: 2`, `role: "antagonistic-final-arbitrator"`, requires `independence.non_writer: true` and `wrote_artifacts: []`, and must have an identity distinct from `worker`, packet `Writer:`, `attacker`, `defender`, and (by default) `reviewer`.
- Truncated model output (`finish_reason: "length"`) MUST be recorded as `parse_status: "INFRA_TRUNCATION"` and `verdict: "UNSCORED"` — never a silent pass or fail.
- Verified via `sealed-ops synthesis-check <packet>` and opt-in `sealed-ops verify <packet> --require-synthesis`.

## Role-Scoped Scaffolds & Pre-Seal Security Lint (v0.5.0)

- `sealed-ops init <packet> --role worker|reviewer|attacker|defender|synthesizer` adds `ROLE.md` defining allowed write paths and forbidden artifacts.
- `sealed-ops lint <packet>` checks for secrets/tokens/PEM headers, private IPv4 addresses, absolute home paths, oversized binaries (`--max-bytes`, default 5 MiB), and CR bytes prior to `seal`. Lines containing `sealed-ops: lint-ignore` are skipped.
