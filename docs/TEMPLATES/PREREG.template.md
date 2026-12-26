# PREREG: <JOB_ID>

Written before the run. Do not change gates after results exist; record any change as a new version.

- Writer: <writer-role>
- Reviewer: <independent-reviewer-role> (must differ from writer)
- Pinned inputs: <path and md5 of each input>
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

## Pass/fail rules in prose

- G1: every input row is either written or explicitly rejected.
- G2: no rows may be rejected.
- G3: at most 1% of cells may be empty.
