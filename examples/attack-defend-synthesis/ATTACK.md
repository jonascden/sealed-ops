# ATTACK: EVAL-42

Adversarial audit of `EVAL-42` by `attacker-agent`.

```json-attack
{
  "attack_id": "ATTACK-EVAL-42-01",
  "packet": "examples/attack-defend",
  "worker": "worker-agent",
  "attacker": "attacker-agent",
  "metrics_sha256": "86fcac24d86b3aec5795e586d99a90f22a018e994114ff49528110e1b5771fca",
  "prereg_sha256": "86e06bf2b599ebfff01db7531d9da03e482c6ef89bf413fea3e15a7eb697f3f6",
  "timestamp": "2026-12-26T18:00:00Z",
  "findings": [
    {
      "id": "A1",
      "severity": "high",
      "target": "METRICS.json",
      "claim": "Boundary null-rate stress input was not verified against trailing whitespace cells.",
      "repro_cmd": "python3 verify_nulls.py --include-whitespace"
    },
    {
      "id": "A2",
      "severity": "medium",
      "target": "RESULT.md",
      "claim": "Duplicate primary-key check was not explicitly logged in retest evidence."
    }
  ],
  "notes": "Two findings raised; A1 is blocking under default --fail-on high."
}
```
