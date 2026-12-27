# Worked Example: Attack / Defend Packet (`EVAL-42`)

This directory is a complete, sealed `sealed-ops` packet demonstrating the 4-role Attack/Defend revision-control protocol (`worker-agent`, `attacker-agent`, `defender-agent`, `reviewer-agent`).

## Verify It Yourself

```bash
# Standalone Attack/Defend check (Python or Go CLI):
sealed-ops defend-check examples/attack-defend --json

# Full read-only packet verification including review verdict + Attack/Defend binding:
sealed-ops verify examples/attack-defend --require-review-only --require-verdict PASS --require-defend --json
```

## Contents

- `CLAIM`, `PREREG.md`, `METRICS.json`, `RESULT.md`, `REVIEW.md` — standard sealed packet artifacts
- `ATTACK.md` — structured `json-attack` block bound to `METRICS.json` and `PREREG.md` SHA-256 digests
- `DEFEND.md` — structured `json-defend` block bound to `ATTACK.md` and local evidence SHA-256 digests
- `evidence/a1-retest.log`, `evidence/a2-retest.log` — hashed evidence artifacts inside the packet
- `SHA256SUMS` — LF-only manifest sealing every file in this packet
