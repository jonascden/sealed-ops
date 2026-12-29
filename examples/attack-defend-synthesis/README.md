# Worked Example: Attack / Defend + Synthesizer Packet (`EVAL-42`)

This directory is a complete, sealed `sealed-ops` packet demonstrating the full 5-role workflow: `worker-agent`, `attacker-agent`, `defender-agent`, `reviewer-agent`, and an independent Position-2 `synthesizer-agent` triggered on a declared uncertainty zone.

## Verify It Yourself

```bash
# Standalone Attack/Defend check:
sealed-ops defend-check examples/attack-defend-synthesis --json

# Standalone Uncertainty-Probes + Synthesizer check:
sealed-ops synthesis-check examples/attack-defend-synthesis --json

# Full read-only packet verification (checksums + review verdict + Attack/Defend + Synthesizer):
sealed-ops verify examples/attack-defend-synthesis \
  --require-review-only --require-verdict PASS \
  --require-defend --require-synthesis --json
```
