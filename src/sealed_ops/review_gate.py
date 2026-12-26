"""Independent review gate: writer != reviewer, artifact-grounded numeric gates."""
from __future__ import annotations

import json
import operator
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path

from sealed_ops import REVIEW_ONLY_HEADER
from sealed_ops.packet import hash_file

VERDICTS = ("PASS", "PASS_WITH_NOTES", "FAIL")
OPS = {
    "<=": operator.le,
    ">=": operator.ge,
    "<": operator.lt,
    ">": operator.gt,
    "==": operator.eq,
    "!=": operator.ne,
}


class ReviewGateError(Exception):
    pass


def normalize_verdict(v: str | None) -> str | None:
    if v is None:
        return None
    v = v.strip().upper().replace("-", "_").replace(" ", "_")
    if v not in VERDICTS:
        raise ReviewGateError(f"verdict must be one of {', '.join(VERDICTS)}, got {v!r}")
    return v


def _dec(x) -> Decimal:
    if isinstance(x, bool) or x is None:
        raise ReviewGateError(f"non-numeric value: {x!r}")
    try:
        d = Decimal(str(x))
    except InvalidOperation as exc:
        raise ReviewGateError(f"non-numeric value: {x!r}") from exc
    if not d.is_finite():
        raise ReviewGateError(f"non-finite value: {x!r}")
    return d


def lookup_metric(metrics: dict, dotted: str):
    cur = metrics
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            raise KeyError(dotted)
    return cur


def load_gates(path: Path) -> list[dict]:
    """Load gates from a JSON file or from a PREREG markdown file.

    Markdown sources may carry a fenced block marked json-gates, or a
    front-matter key gates_json holding a JSON array.
    """
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        m = re.search(r"```json-gates\s*\n(.*?)\n?```", text, re.S)
        if m:
            data = json.loads(m.group(1))
        else:
            fm = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.S)
            found = None
            if fm:
                for line in fm.group(1).split("\n"):
                    if line.strip().startswith("gates_json:"):
                        found = line.split(":", 1)[1].strip()
            if found is None:
                raise ReviewGateError(f"no machine-readable gates found in {path}")
            data = json.loads(found)
    gates = data.get("gates", data) if isinstance(data, dict) else data
    if not isinstance(gates, list) or not gates:
        raise ReviewGateError("gates must be a non-empty list")
    for g in gates:
        if not isinstance(g, dict) or "metric" not in g or "op" not in g or "limit" not in g:
            raise ReviewGateError(f"gate missing metric/op/limit: {g!r}")
        if g["op"] not in OPS:
            raise ReviewGateError(f"unsupported operator {g['op']!r}")
    return gates


def _margin(op: str, value: Decimal, limit: Decimal) -> Decimal:
    if op in ("<=", "<"):
        return limit - value
    if op in (">=", ">"):
        return value - limit
    return abs(value - limit) if op == "!=" else -(abs(value - limit))


def _rounding_masked(value: Decimal, limit: Decimal, passed: bool) -> str | None:
    """Detect a failing raw value that rounds to the limit at some display precision."""
    if passed or value == limit:
        return None
    if abs(value - limit) >= Decimal(1):
        return None
    for places in range(0, 7):
        q = Decimal(1).scaleb(-places)
        try:
            if value.quantize(q) == limit.quantize(q) and value != limit:
                return f"raw value rounds to the limit at {places} decimal place(s)"
        except InvalidOperation:
            continue
    return None


def evaluate_gates(metrics: dict, gates: list[dict]) -> list[dict]:
    results = []
    for i, g in enumerate(gates):
        gid = str(g.get("id", f"gate-{i + 1}"))
        res = {"id": gid, "metric": g["metric"], "op": g["op"], "limit": str(g["limit"])}
        try:
            raw = lookup_metric(metrics, g["metric"])
            value = _dec(raw)
        except (KeyError, ReviewGateError) as exc:
            res.update(value=None, passed=False, margin=None,
                       detail=f"metric missing or non-numeric: {exc}")
            results.append(res)
            continue
        limit = _dec(g["limit"])
        passed = bool(OPS[g["op"]](value, limit))
        margin = _margin(g["op"], value, limit)
        res.update(
            value=repr(raw) if isinstance(raw, float) else str(raw),
            passed=passed,
            margin=str(margin),
            detail="ok" if passed else "gate failed on raw unrounded value",
        )
        masked = _rounding_masked(value, limit, passed)
        if masked:
            res["rounding_masked"] = True
            res["detail"] = "rounding-masked boundary failure: " + masked
        results.append(res)
    return results


def run_review_gate(
    metrics_path: Path,
    gates_path: Path,
    writer: str,
    reviewer: str,
    writer_verdict: str | None = None,
    reviewer_verdict: str | None = None,
    tiebreaker: str | None = None,
    tiebreaker_verdict: str | None = None,
    result_prose: Path | None = None,
    prereg_path: Path | None = None,
    out: Path | None = None,
    force: bool = False,
) -> dict:
    writer_n = writer.strip()
    reviewer_n = reviewer.strip()
    if not writer_n or not reviewer_n:
        raise ReviewGateError("writer and reviewer names are required")
    if writer_n.casefold() == reviewer_n.casefold():
        raise ReviewGateError(f"self-review rejected: writer and reviewer are both {writer_n!r}")

    wv = normalize_verdict(writer_verdict)
    rv = normalize_verdict(reviewer_verdict)
    tv = normalize_verdict(tiebreaker_verdict)

    metrics_p = Path(metrics_path)
    gates_p = Path(gates_path)
    metrics = json.loads(metrics_p.read_text(encoding="utf-8"))
    if not isinstance(metrics, dict):
        raise ReviewGateError("METRICS.json must be a JSON object")
    gates = load_gates(gates_p)
    metrics_sha256 = hash_file(metrics_p, "sha256")
    gates_sha256 = hash_file(gates_p, "sha256")
    eff_prereg: Path | None = None
    if prereg_path is not None:
        eff_prereg = Path(prereg_path)
    elif gates_p.suffix.lower() == ".md":
        eff_prereg = gates_p
    elif (metrics_p.parent / "PREREG.md").is_file():
        eff_prereg = metrics_p.parent / "PREREG.md"
    prereg_sha256 = hash_file(eff_prereg, "sha256") if (eff_prereg and eff_prereg.is_file()) else None
    gate_results = evaluate_gates(metrics, gates)
    gates_pass = all(r["passed"] for r in gate_results)

    notes: list[str] = []
    tiebreak_used = False
    if wv is None and rv is None:
        decision = "PASS"
        notes.append("no party verdicts supplied; decision derived from numeric gates only")
    elif rv is None:
        decision = wv
        notes.append("no reviewer verdict supplied; numeric gates decide")
    elif wv is None or wv == rv:
        decision = rv
    else:
        if not tiebreaker or tv is None:
            raise ReviewGateError(
                f"writer verdict {wv} disagrees with reviewer verdict {rv}; "
                "a third-party tiebreaker (--tiebreaker and --tiebreaker-verdict) is required"
            )
        tb = tiebreaker.strip()
        if tb.casefold() in {writer_n.casefold(), reviewer_n.casefold()}:
            raise ReviewGateError("tiebreaker must be a third party, distinct from writer and reviewer")
        tiebreak_used = True
        decision = tv
        notes.append(f"disagreement {wv} vs {rv} resolved by third-party tiebreaker {tb}: {tv}")

    if not gates_pass and decision != "FAIL":
        notes.append(f"numeric gates failed; verdict downgraded from {decision} to FAIL")
        decision = "FAIL"

    prose_flags: list[str] = []
    if result_prose is not None:
        prose = Path(result_prose).read_text(encoding="utf-8", errors="replace")
        for r in gate_results:
            if r.get("rounding_masked"):
                prose_flags.append(f"{r['id']}: {r['detail']}")
        if re.search(r"(?i)\b(ready to (ship|merge|deploy|promote)|approved for (release|promotion))\b", prose):
            prose_flags.append("prose claims promotion readiness on a REVIEW_ONLY candidate")
            if decision == "PASS":
                decision = "PASS_WITH_NOTES"
    if any(r.get("rounding_masked") for r in gate_results) and decision == "PASS":
        decision = "PASS_WITH_NOTES"

    lines = [
        REVIEW_ONLY_HEADER,
        "",
        "# Independent Review",
        "",
        f"- Writer: {writer_n}" + (f" (claimed {wv})" if wv else ""),
        f"- Reviewer: {reviewer_n}" + (f" (verdict {rv})" if rv else ""),
        "- writer != reviewer: confirmed",
        f"- METRICS_SHA256: {metrics_sha256}",
    ]
    if prereg_sha256:
        lines.append(f"- PREREG_SHA256: {prereg_sha256}")
    lines.append(f"- GATES_SHA256: {gates_sha256}")
    if tiebreak_used:
        lines.append(f"- Tiebreaker: {tiebreaker.strip()} (verdict {tv})")
    lines += [
        f"- Numeric gates passed: {sum(1 for r in gate_results if r['passed'])}/{len(gate_results)}",
        "",
        "## Gate Results (raw unrounded values)",
        "",
        "| GATE | METRIC | RAW VALUE | OP | LIMIT | MARGIN | RESULT |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in gate_results:
        lines.append(
            f"| {r['id']} | {r['metric']} | {r['value']} | {r['op']} | {r['limit']} | "
            f"{r['margin']} | {'PASS' if r['passed'] else 'FAIL'} |"
        )
    if any(not r["passed"] for r in gate_results) or prose_flags or notes:
        lines += ["", "## Notes", ""]
        for r in gate_results:
            if not r["passed"]:
                lines.append(f"- {r['id']}: {r['detail']}")
        for p in prose_flags:
            lines.append(f"- {p}")
        for n in notes:
            lines.append(f"- {n}")
    lines += [
        "",
        "## Verdict",
        "",
        f"VERDICT: {decision}",
        "",
        "This review clears or blocks technical gates only. Promotion, release, or deployment "
        "requires explicit human approval.",
        "",
    ]
    review_md = "\n".join(lines)

    if out is not None:
        out = Path(out)
        if out.exists() and not force:
            raise ReviewGateError(f"{out} already exists; reviews are immutable, write a new versioned file")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(review_md, encoding="utf-8", newline="\n")

    return {
        "writer": writer_n,
        "reviewer": reviewer_n,
        "independent": True,
        "tiebreak_used": tiebreak_used,
        "metrics_sha256": metrics_sha256,
        "prereg_sha256": prereg_sha256,
        "gates_sha256": gates_sha256,
        "gates": gate_results,
        "gates_passed": gates_pass,
        "verdict": decision,
        "review_md": review_md,
        "out": str(out) if out else None,
    }
