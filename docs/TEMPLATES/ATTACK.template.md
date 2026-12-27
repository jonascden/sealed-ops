# ATTACK: <JOB_ID>

Adversarial review produced by an identity distinct from the worker. Bind the exact SHA-256 digests of `METRICS.json` and `PREREG.md` before handing off to the defender.

```json-attack
{
  "attack_id": "ATTACK-<JOB_ID>-01",
  "packet": "<packet-dir>",
  "worker": "<worker-agent>",
  "attacker": "<attacker-agent>",
  "metrics_sha256": "<64-hex-sha256-of-METRICS.json>",
  "prereg_sha256": "<64-hex-sha256-of-PREREG.md>",
  "timestamp": "2026-12-26T00:00:00Z",
  "findings": [
    {
      "id": "A1",
      "severity": "high",
      "target": "METRICS.json",
      "claim": "<specific falsifiable claim or failure mode>",
      "repro_cmd": "<optional command to reproduce>"
    }
  ],
  "notes": "<optional prose summary>"
}
```

## Narrative Notes

- Summarize attack vectors attempted and reproduction steps.
