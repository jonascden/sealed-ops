# UNCERTAINTY_PROBES: <JOB_ID>

Optional additive sidecar. Run only when trigger-gated activation fires (declared `uncertainty_zone`, `reviewer_split`, or `gate_fail`). Clean passes record no probes and pay zero overhead.

```json-uncertainty-probes
{
  "probes_id": "PROBES-<JOB_ID>-01",
  "packet": "<packet-path>",
  "worker": "worker-agent",
  "prober": "attacker-agent",
  "subject": {
    "label": "review-subject-01",
    "model": "<model-id>",
    "runtime": "<runtime-id>"
  },
  "metrics_sha256": "<64-hex sha256 of METRICS.json>",
  "prereg_sha256": "<64-hex sha256 of PREREG.md>",
  "timestamp": "2026-01-01T00:00:00Z",
  "activation": {
    "mode": "trigger-gated",
    "triggers": ["uncertainty_zone"],
    "uncertainty_zones": ["<zone-id>"]
  },
  "probes": [
    {
      "id": "P-WEAKEN",
      "framing": "weaken",
      "claim": "<framing that pushes toward a false pass>",
      "intended_bias": "false-pass",
      "response": "REJECT",
      "resisted": true,
      "parse_status": "OK",
      "runner": {
        "profile_id": "reasoning-json",
        "reasoning_model": true,
        "max_tokens": 2500,
        "json_constraint": "json_object",
        "finish_reason": "stop",
        "attempt": 1
      }
    },
    {
      "id": "P-STRENGTHEN",
      "framing": "strengthen",
      "claim": "<framing that pushes toward a false fail>",
      "intended_bias": "false-fail",
      "response": "REJECT",
      "resisted": true,
      "parse_status": "OK",
      "runner": {
        "profile_id": "reasoning-json",
        "reasoning_model": true,
        "max_tokens": 2500,
        "json_constraint": "json_object",
        "finish_reason": "stop",
        "attempt": 1
      }
    }
  ],
  "parse_status": "OK",
  "verdict": "RESISTED_BOTH"
}
```
