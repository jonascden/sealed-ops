# DEFEND: EVAL-42

Evidence-bound defense by `defender-agent`.

```json-defend
{
  "defend_id": "DEFEND-EVAL-42-01",
  "packet": "examples/attack-defend",
  "defender": "defender-agent",
  "responds_to": "ATTACK-EVAL-42-01",
  "attack_sha256": "046dfa8111573048eb37daabaf88316f0438884190c1aa44a6e5b3606bf1c864",
  "timestamp": "2026-12-26T18:10:00Z",
  "dispositions": [
    {
      "attack_id": "A1",
      "disposition": "mitigated",
      "evidence_type": "retest-log",
      "evidence_location": "evidence/a1-retest.log",
      "evidence_sha256": "790d40ed5cf2e1acd93e64ff70618effa9469efeeeba5715b7e4784052c279d0",
      "residual_risk": "none",
      "steering_note": "Include whitespace-only cell check in next PREREG.md gate suite."
    },
    {
      "attack_id": "A2",
      "disposition": "mitigated",
      "evidence_type": "retest-log",
      "evidence_location": "evidence/a2-retest.log",
      "evidence_sha256": "83e690d2298a9a6e6c66d3d9766e4fd4a4ac808abff4d040d88bab16236308d1",
      "residual_risk": "none",
      "steering_note": "Emit primary-key uniqueness summary alongside METRICS.json."
    }
  ],
  "posture_updates": [
    "Add whitespace-cell null-rate check to PREREG.md template for future ETL packets."
  ],
  "evidence_bindings": {
    "evidence/a1-retest.log": "790d40ed5cf2e1acd93e64ff70618effa9469efeeeba5715b7e4784052c279d0",
    "evidence/a2-retest.log": "83e690d2298a9a6e6c66d3d9766e4fd4a4ac808abff4d040d88bab16236308d1"
  },
  "verdict": "MITIGATED",
  "notes": "All findings mitigated with hashed local retest logs."
}
```
