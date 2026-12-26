#!/usr/bin/env python3
"""Neutral example worker: migrate a quarterly sales CSV into a normalized release file.

Usage: worker.py <input.csv> <packet_dir>
Writes METRICS.json, RESULT.md and output/quarterly_sales_normalized.csv into the packet.
Reads the input strictly read-only.
"""
from __future__ import annotations

import csv
import json
import sys
from decimal import Decimal, InvalidOperation
from pathlib import Path

HEADER = "REVIEW_ONLY / DERIVED_NOT_ACCEPTED"


def main() -> int:
    src = Path(sys.argv[1])
    packet = Path(sys.argv[2])
    out_dir = packet / "output"
    out_dir.mkdir(parents=True, exist_ok=True)

    with open(src, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    normalized = []
    rejected = 0
    nulls = 0
    cells = 0
    seen: set[str] = set()
    duplicates = 0
    source_total = Decimal("0")
    for row in rows:
        cells += len(row)
        nulls += sum(1 for v in row.values() if v is None or str(v).strip() == "")
        try:
            units = int(row["units"])
            price = Decimal(row["unit_price"])
            amount = (Decimal(units) * price).quantize(Decimal("0.01"))
        except (KeyError, ValueError, InvalidOperation, TypeError):
            rejected += 1
            continue
        if row["order_id"] in seen:
            duplicates += 1
        seen.add(row["order_id"])
        source_total += amount
        normalized.append(
            {
                "order_id": row["order_id"],
                "region": row["region"].strip().upper(),
                "order_date": row["order_date"],
                "units": units,
                "unit_price": f"{price:.2f}",
                "amount": f"{amount:.2f}",
            }
        )

    out_csv = out_dir / "quarterly_sales_normalized.csv"
    fields = ["order_id", "region", "order_date", "units", "unit_price", "amount"]
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows(normalized)

    with open(out_csv, newline="", encoding="utf-8") as fh:
        migrated_total = sum((Decimal(r["amount"]) for r in csv.DictReader(fh)), Decimal("0"))

    metrics = {
        "schema": "sealed-ops.metrics/v1",
        "rows_in": len(rows),
        "rows_out": len(normalized),
        "row_count_delta": len(normalized) + rejected - len(rows),
        "rejected_rows": rejected,
        "null_rate": (nulls / cells) if cells else 0.0,
        "duplicate_order_ids": duplicates,
        "source_total": str(source_total),
        "migrated_total": str(migrated_total),
        "total_abs_delta": str(abs(migrated_total - source_total)),
    }
    (packet / "METRICS.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8", newline="\n")
    (packet / "RESULT.md").write_text(
        f"{HEADER}\n\n"
        "# Result: quarterly sales migration\n\n"
        f"- Rows read: {metrics['rows_in']}\n"
        f"- Rows written: {metrics['rows_out']}\n"
        f"- Rejected rows: {rejected}\n"
        f"- Source total: {source_total}\n"
        f"- Migrated total: {migrated_total}\n"
        f"- Absolute total delta: {metrics['total_abs_delta']}\n\n"
        "Candidate output only. Release requires independent review and human approval.\n",
        encoding="utf-8",
        newline="\n",
    )
    print(f"worker wrote {len(normalized)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
