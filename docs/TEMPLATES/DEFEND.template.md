# DEFEND: <JOB_ID>

Evidence-bound response produced by an identity distinct from both worker and attacker. Bind the exact SHA-256 digest of `ATTACK.md` and hash every local evidence artifact inside the packet.

```json-defend
{
  "defend_id": "DEFEND-<JOB_ID>-01",
  "packet": "<packet-dir>",
  "defender": "<defender-agent>",
  "responds_to": "ATTACK-<JOB_ID>-01",
  "attack_sha256": "<64-hex-sha256-of-ATTACK.md>",
  "timestamp": "2026-12-26T00:05:00Z",
  "dispositions": [
    {
      "attack_id": "A1",
      "disposition": "mitigated",
      "evidence_type": "retest-log",
      "evidence_location": "evidence/a1-retest.log",
      "evidence_sha256": "<64-hex-sha256-of-evidence-file>",
      "residual_risk": "none",
      "steering_note": "<posture or gate update for the next cycle>"
    }
  ],
  "posture_updates": [
    "<rule or gate to carry into the next PREREG.md>"
  ],
  "evidence_bindings": {
    "evidence/a1-retest.log": "<64-hex-sha256-of-evidence-file>"
  },
  "verdict": "MITIGATED",
  "notes": "<optional prose summary>"
}
```

## Narrative Notes

- Explain how each finding was verified and what residual risk remains.
- Promotion remains a separate human decision.
