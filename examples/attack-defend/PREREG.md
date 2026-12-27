# PREREG: EVAL-42

Written before execution. Gates are locked prior to running the worker.

- Writer: worker-agent
- Reviewer: reviewer-agent
- Attacker: attacker-agent
- Defender: defender-agent
- Promotion: human approval only

```json-gates
{
  "gates": [
    {"id": "G1-row-conservation", "metric": "row_count_delta", "op": "==", "limit": 0},
    {"id": "G2-rejected-rows", "metric": "rejected_rows", "op": "<=", "limit": 0},
    {"id": "G3-null-rate", "metric": "null_rate", "op": "<=", "limit": 0.01}
  ]
}
```
