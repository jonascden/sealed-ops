# SYNTHESIZER: <JOB_ID>

Optional additive sidecar. Position-2 antagonistic final arbitrator (independent of worker/writer, attacker, defender, and by default reviewer). Advisory only — promotion stays a separate human decision.

```json-synthesizer
{
  "synthesizer_id": "SYNTH-<JOB_ID>-01",
  "packet": "<packet-path>",
  "synthesizer": "synthesizer-agent",
  "position": 2,
  "role": "antagonistic-final-arbitrator",
  "method_ref": "arXiv:2612.11008",
  "worker": "worker-agent",
  "attacker": "attacker-agent",
  "defender": "defender-agent",
  "reviewer": "reviewer-agent",
  "metrics_sha256": "<64-hex sha256 of METRICS.json>",
  "prereg_sha256": "<64-hex sha256 of PREREG.md>",
  "probes_sha256": "<64-hex sha256 of UNCERTAINTY_PROBES.md>",
  "timestamp": "2026-01-01T00:05:00Z",
  "activation": {
    "mode": "trigger-gated",
    "triggers": ["uncertainty_zone"],
    "uncertainty_zones": ["<zone-id>"]
  },
  "independence": {
    "non_writer": true,
    "wrote_artifacts": [],
    "reviewer_distinct_required": true,
    "statement": "synthesizer != writer: confirmed"
  },
  "arbitration": {
    "weaken_response": "REJECT",
    "strengthen_response": "REJECT",
    "deferred_to_framing": "none",
    "split_difference": false,
    "rationale": "<artifact-grounded rationale>"
  },
  "runner": {
    "profile_id": "reasoning-json",
    "reasoning_model": true,
    "max_tokens": 2500,
    "json_constraint": "json_object",
    "finish_reason": "stop",
    "attempt": 1
  },
  "parse_status": "OK",
  "verdict": "UPHOLD",
  "notes": "Promotion remains a separate human decision."
}
```
