"""Append-only, hash-chained, cross-platform locked Markdown ledger, verifier, and rulings index."""
from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sealed_ops.filelock import file_lock
from sealed_ops.packet import hash_file

HEADER = "| TIMESTAMP | JOB_ID | OWNER | STATUS | NOTES | PREV_SHA256 | ROW_SHA256 |"
SEPARATOR = "| --- | --- | --- | --- | --- | --- | --- |"
COLUMNS = ("TIMESTAMP", "JOB_ID", "OWNER", "STATUS", "NOTES", "PREV_SHA256", "ROW_SHA256")
GENESIS_HASH = "0" * 64
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
SUFFIXES = ("-CLOSEOUT", "-SUPERSEDED")

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
# Private LAN / loopback IPv4 ranges (RFC1918 + 127.0.0.0/8), assembled so source stays neutral.
_PRIVATE_IPV4_RE = (
    r"(?<![A-Za-z0-9_.])(?:"
    + r"10\." + _OCTET + r"\." + _OCTET + r"\." + _OCTET
    + r"|127\." + _OCTET + r"\." + _OCTET + r"\." + _OCTET
    + r"|172\.(?:1[6-9]|2\d|3[01])\." + _OCTET + r"\." + _OCTET
    + r"|" + "192" + r"\." + "168" + r"\." + _OCTET + r"\." + _OCTET
    + r")(?![A-Za-z0-9_.])"
)
# Any valid non-version IPv4 address (opt-in via --forbid-ips).
ANY_IPV4_RE = r"(?<![A-Za-z0-9_.])" + r"\.".join([_OCTET] * 4) + r"(?![A-Za-z0-9_.])"

# Patterns that must never land in a shared ledger. Callers may add more with --forbid.
DEFAULT_FORBIDDEN = (
    r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\s*[:=]\s*\S+",
    r"\bsk-[A-Za-z0-9_-]{16,}",
    r"\bxai-[A-Za-z0-9]{16,}",
    r"\bgh[pousr]_[A-Za-z0-9]{20,}",
    r"\bAKIA[0-9A-Z]{16}\b",
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    _PRIVATE_IPV4_RE,
    # Absolute personal home-directory paths, assembled so this source file does not contain them.
    "(?:" + "/" + "Users/|" + "/" + "home/|" + r"[A-Za-z]:" + "\\\\" + "Users" + "\\\\" + ")",
)


class LedgerError(Exception):
    """Raised when an append is refused. Nothing is written."""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_timestamp(ts: str) -> str:
    if not TIMESTAMP_RE.match(ts):
        raise LedgerError(f"timestamp must be UTC ISO-8601 ending in Z, got {ts!r}")
    base = ts[:-1]
    fmt = "%Y-%m-%dT%H:%M:%S.%f" if "." in base else "%Y-%m-%dT%H:%M:%S"
    try:
        datetime.strptime(base, fmt)
    except ValueError as exc:
        raise LedgerError(f"timestamp is not a real date/time: {ts!r}") from exc
    return ts


def compute_row_hash(prev_sha256: str, ts: str, job_id: str, owner: str, status: str, notes: str) -> str:
    """Compute canonical chained SHA-256 over prev_sha256 + LF + 5-column canonical row."""
    canonical = f"| {ts} | {job_id} | {owner} | {status} | {notes} |"
    payload = f"{prev_sha256}\n{canonical}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _split_row(line: str) -> list[str] | None:
    s = line.strip()
    if not s.startswith("|") or not s.endswith("|"):
        return None
    return [c.strip() for c in s[1:-1].split("|")]


def parse_ledger(text: str) -> list[dict]:
    rows = []
    for lineno, line in enumerate(text.split("\n"), 1):
        cells = _split_row(line)
        if cells is None or len(cells) != 7:
            continue
        if cells[0] == "TIMESTAMP" or set(cells[0]) <= {"-", ":"}:
            continue
        row = dict(zip(COLUMNS, cells))
        row["line"] = lineno
        row["raw"] = line
        rows.append(row)
    return rows


def verify_ledger(ledger: Path, expected_head: str | None = None) -> dict:
    """Strictly read-only integrity and hash-chain check of an append-only ledger."""
    ledger = Path(ledger)
    report: dict = {
        "ledger": str(ledger),
        "ok": False,
        "rows": 0,
        "head_sha256": None,
        "ledger_sha256": None,
        "problems": [],
    }
    problems: list[str] = report["problems"]
    if not ledger.is_file():
        problems.append(f"ledger file not found: {ledger}")
        return report

    raw = ledger.read_bytes()
    report["ledger_sha256"] = hashlib.sha256(raw).hexdigest()
    cr_count = raw.count(b"\r")
    if cr_count:
        problems.append(f"ledger contains {cr_count} CR byte(s); LF-only required")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        problems.append("ledger is not valid UTF-8")
        return report

    if not text.strip():
        problems.append("ledger is empty")
        return report

    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    elif text and not text.endswith("\n"):
        problems.append("ledger does not end with a newline")

    seen_header = False
    seen_sep = False
    seen_ids: set[str] = set()
    row_count = 0
    expected_prev = GENESIS_HASH
    head_sha256: str | None = None

    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            problems.append(f"line {lineno}: blank line inside ledger table")
            continue
        cells = _split_row(line)
        if cells is None or len(cells) != 7:
            problems.append(f"line {lineno}: malformed table row (expected 7 columns)")
            continue
        if not seen_header:
            if tuple(cells) != COLUMNS:
                problems.append(f"line {lineno}: expected header {HEADER!r}")
            seen_header = True
            continue
        if not seen_sep:
            if not all(c and set(c) <= {"-", ":"} for c in cells):
                problems.append(f"line {lineno}: expected markdown separator row")
            seen_sep = True
            continue

        ts, jid, owner, status, notes, prev_sha, row_sha = cells
        try:
            validate_timestamp(ts)
        except LedgerError as exc:
            problems.append(f"line {lineno}: {exc}")
        if not JOB_ID_RE.match(jid):
            problems.append(f"line {lineno}: invalid JOB_ID {jid!r}")
        if not owner:
            problems.append(f"line {lineno}: empty OWNER")
        if not status:
            problems.append(f"line {lineno}: empty STATUS")
        if not notes:
            problems.append(f"line {lineno}: empty NOTES")

        if jid in seen_ids:
            problems.append(f"line {lineno}: duplicate JOB_ID {jid!r}")
        base = base_job_id(jid)
        if base != jid and base not in seen_ids:
            problems.append(f"line {lineno}: {jid!r} references {base!r}, which does not appear earlier")

        if not HEX64_RE.match(prev_sha):
            problems.append(f"line {lineno}: invalid PREV_SHA256 {prev_sha!r}")
        elif prev_sha != expected_prev:
            problems.append(
                f"line {lineno}: hash chain broken (PREV_SHA256={prev_sha}, expected {expected_prev})"
            )

        recomputed = compute_row_hash(prev_sha, ts, jid, owner, status, notes)
        if not HEX64_RE.match(row_sha):
            problems.append(f"line {lineno}: invalid ROW_SHA256 {row_sha!r}")
        elif row_sha != recomputed:
            problems.append(
                f"line {lineno}: ROW_SHA256 mismatch (recorded {row_sha}, recomputed {recomputed})"
            )

        expected_prev = row_sha
        head_sha256 = row_sha
        seen_ids.add(jid)
        row_count += 1

    if not seen_header or not seen_sep:
        problems.append("ledger missing header or separator row")

    report["rows"] = row_count
    report["head_sha256"] = head_sha256

    if expected_head is not None:
        exp = expected_head.strip().lower()
        if not HEX64_RE.match(exp):
            problems.append(f"invalid --expected-head value: {expected_head!r}")
        elif head_sha256 != exp:
            problems.append(f"expected head mismatch: expected {exp}, got {head_sha256}")

    report["ok"] = not problems
    return report


def base_job_id(job_id: str) -> str:
    for suf in SUFFIXES:
        if job_id.endswith(suf):
            return job_id[: -len(suf)]
    return job_id


def _check_forbidden(values: list[str], extra: list[str] | None, forbid_ips: bool = False) -> None:
    patterns = list(DEFAULT_FORBIDDEN) + list(extra or [])
    if forbid_ips:
        patterns.append(ANY_IPV4_RE)
    for value in values:
        for pat in patterns:
            if re.search(pat, value):
                raise LedgerError(f"forbidden token matched pattern {pat!r}; refusing to append")


def _clean_cell(name: str, value: str) -> str:
    if "\r" in value or "\n" in value:
        raise LedgerError(f"{name} contains CR or LF; rows must be single LF-terminated lines")
    if "|" in value:
        raise LedgerError(f"{name} contains '|', which would break the table")
    value = value.strip()
    if not value:
        raise LedgerError(f"{name} must not be empty")
    return value


def append_row(
    ledger: Path,
    job_id: str,
    owner: str,
    status: str,
    notes: str = "-",
    timestamp: str | None = None,
    requires_logged: list[str] | None = None,
    forbid: list[str] | None = None,
    forbid_ips: bool = False,
) -> dict:
    ledger = Path(ledger)
    ts = validate_timestamp(timestamp) if timestamp else utc_now()
    job_id = _clean_cell("JOB_ID", job_id)
    owner = _clean_cell("OWNER", owner)
    status = _clean_cell("STATUS", status).upper()
    notes = _clean_cell("NOTES", notes) if notes and notes.strip() else "-"
    if not JOB_ID_RE.match(job_id):
        raise LedgerError(f"JOB_ID has invalid characters: {job_id!r}")
    for dep in requires_logged or []:
        _clean_cell("--requires-logged", dep)
    _check_forbidden([job_id, owner, status, notes], forbid, forbid_ips=forbid_ips)

    ledger.parent.mkdir(parents=True, exist_ok=True)
    lock_path = ledger.with_name(ledger.name + ".lock")
    with file_lock(lock_path):
        existing = ledger.read_bytes() if ledger.exists() else b""
        if b"\r" in existing:
            raise LedgerError("existing ledger contains CR bytes; refusing to append")
        text = existing.decode("utf-8")
        rows = parse_ledger(text)
        ids = {r["JOB_ID"] for r in rows}

        if job_id in ids:
            raise LedgerError(f"JOB_ID {job_id!r} is already on the ledger (append-only idempotency)")
        base = base_job_id(job_id)
        if base != job_id and base not in ids:
            raise LedgerError(f"{job_id!r} references {base!r}, which is not on the ledger")

        for dep in requires_logged or []:
            if dep not in ids:
                raise LedgerError(
                    f"close-out gate: required row {dep!r} is not on the ledger; refusing to log {job_id!r}"
                )

        if rows:
            prev_sha256 = rows[-1]["ROW_SHA256"]
            if not HEX64_RE.match(prev_sha256):
                raise LedgerError(f"existing ledger tail has invalid ROW_SHA256: {prev_sha256!r}")
        else:
            prev_sha256 = GENESIS_HASH

        row_sha256 = compute_row_hash(prev_sha256, ts, job_id, owner, status, notes)

        prefix = b""
        if not existing:
            prefix = (HEADER + "\n" + SEPARATOR + "\n").encode("utf-8")
        elif not existing.endswith(b"\n"):
            prefix = b"\n"
        row = f"| {ts} | {job_id} | {owner} | {status} | {notes} | {prev_sha256} | {row_sha256} |"
        payload = prefix + (row + "\n").encode("utf-8")

        fd = os.open(ledger, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
        try:
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)

        final = ledger.read_bytes()
        line_no = final.decode("utf-8").count("\n")
        return {
            "ledger": str(ledger),
            "line": line_no,
            "row": row,
            "prev_sha256": prev_sha256,
            "row_sha256": row_sha256,
            "ledger_sha256": hashlib.sha256(final).hexdigest(),
        }


def prereg_commit(
    prereg_path: Path,
    ledger_path: Path,
    job_id: str,
    owner: str,
    gates_path: Path | None = None,
    notes: str = "-",
    timestamp: str | None = None,
) -> dict:
    """Hash PREREG.md (and optional gates.json) and append a PREREG commitment row to the ledger."""
    prereg_path = Path(prereg_path)
    if not prereg_path.is_file():
        raise FileNotFoundError(f"prereg file not found: {prereg_path}")
    prereg_sha = hash_file(prereg_path, "sha256")

    gates_sha: str | None = None
    note_parts = [f"prereg_sha256={prereg_sha}"]
    if gates_path is not None:
        gp = Path(gates_path)
        if not gp.is_file():
            raise FileNotFoundError(f"gates file not found: {gp}")
        gates_sha = hash_file(gp, "sha256")
        note_parts.append(f"gates_sha256={gates_sha}")
    if notes and notes.strip() and notes.strip() != "-":
        note_parts.append(notes.strip())

    committed_notes = "; ".join(note_parts)
    res = append_row(
        ledger_path,
        job_id=job_id,
        owner=owner,
        status="PREREG",
        notes=committed_notes,
        timestamp=timestamp,
    )
    out = {
        "job_id": job_id,
        "prereg": str(prereg_path),
        "prereg_sha256": prereg_sha,
        "ledger": res["ledger"],
        "line": res["line"],
        "prev_sha256": res["prev_sha256"],
        "row_sha256": res["row_sha256"],
        "ledger_sha256": res["ledger_sha256"],
    }
    if gates_path is not None and gates_sha is not None:
        out["gates"] = str(gates_path)
        out["gates_sha256"] = gates_sha
    return out


def _parse_ts(ts: str) -> datetime | None:
    try:
        validate_timestamp(ts)
    except LedgerError:
        return None
    base = ts[:-1]
    fmt = "%Y-%m-%dT%H:%M:%S.%f" if "." in base else "%Y-%m-%dT%H:%M:%S"
    return datetime.strptime(base, fmt).replace(tzinfo=timezone.utc)


def rulings_index(
    ledger: Path,
    out: Path | None = None,
    queue: Path | None = None,
    stale_days: float = 7.0,
    now: datetime | None = None,
) -> dict:
    """Extract rulings from the ledger without modifying the ledger or queue."""
    ledger = Path(ledger)
    ledger_bytes = ledger.read_bytes()
    ledger_sha = hashlib.sha256(ledger_bytes).hexdigest()
    rows = parse_ledger(ledger_bytes.decode("utf-8"))

    superseded = {
        r["JOB_ID"][: -len("-SUPERSEDED")]
        for r in rows
        if r["JOB_ID"].endswith("-SUPERSEDED")
    }
    closed = {
        base_job_id(r["JOB_ID"])
        for r in rows
        if r["JOB_ID"].endswith("-CLOSEOUT")
        or r["STATUS"] in {"CLOSED", "DONE", "SUPERSEDED", "REJECTED"}
    }
    all_ids = {r["JOB_ID"] for r in rows} | {base_job_id(r["JOB_ID"]) for r in rows}
    rulings = [
        r
        for r in rows
        if not r["JOB_ID"].endswith("-SUPERSEDED")
        and (
            r["STATUS"] in {"RULING", "POLICY", "DECISION"}
            or r["JOB_ID"].startswith(("RULING-", "DECISION-", "POLICY-"))
        )
    ]

    lines = [
        "# RULINGS-INDEX",
        "",
        "Derived read-only from " + ledger.name + f" (sha256: {ledger_sha}).",
        "Do not edit by hand; regenerate after appending to the ledger.",
        "",
        "## Rulings",
        "",
        "| TIMESTAMP | JOB_ID | OWNER | STATUS | ACTIVE | NOTES |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in rulings:
        active = "SUPERSEDED" if r["JOB_ID"] in superseded else "ACTIVE"
        lines.append(
            f"| {r['TIMESTAMP']} | {r['JOB_ID']} | {r['OWNER']} | {r['STATUS']} | {active} | {r['NOTES']} |"
        )
    if not rulings:
        lines.append("| - | - | - | - | - | No ruling rows logged yet. |")
    lines.append("")

    audit = None
    if queue is not None:
        queue = Path(queue)
        qbytes = queue.read_bytes()
        qdata = json.loads(qbytes.decode("utf-8"))
        items = qdata.get("items", qdata) if isinstance(qdata, dict) else qdata
        seen: dict[str, int] = {}
        stale, already_closed, unknown = [], [], []
        now = now or datetime.now(timezone.utc)
        for item in items:
            jid = str(item.get("job_id") or item.get("id") or "")
            status = str(item.get("status") or "").upper()
            seen[jid] = seen.get(jid, 0) + 1
            if base_job_id(jid) in closed and status not in {"CLOSED", "DONE", "SUPERSEDED", "ARCHIVED"}:
                already_closed.append(jid)
            if jid and jid not in all_ids:
                unknown.append(jid)
            upd = item.get("updated") or item.get("timestamp")
            dt = _parse_ts(upd) if isinstance(upd, str) else None
            if status in {"STALE", "RETIRED", "EXPIRED"} or (
                dt is not None and now - dt > timedelta(days=stale_days) and status not in {"CLOSED", "DONE"}
            ):
                stale.append(jid)
        dup = sorted(j for j, n in seen.items() if n > 1)
        audit = {
            "queue": str(queue),
            "queue_sha256": hashlib.sha256(qbytes).hexdigest(),
            "items": len(items),
            "duplicate": dup,
            "stale": sorted(set(stale)),
            "already_closed": sorted(set(already_closed)),
            "not_on_ledger": sorted(set(unknown)),
        }
        audit["clean"] = not (dup or stale or already_closed)
        lines += [
            "## Queue Audit",
            "",
            "- Queue: " + queue.name + f" ({audit['items']} items)",
            "- Duplicate job IDs: " + (", ".join(dup) or "none"),
            "- Stale items: " + (", ".join(audit["stale"]) or "none"),
            "- Already closed on ledger but still open in queue: " + (", ".join(audit["already_closed"]) or "none"),
            "- Queue items not on ledger: " + (", ".join(audit["not_on_ledger"]) or "none"),
            "",
        ]

    content = "\n".join(lines)
    if out is not None:
        out = Path(out)
        if out.resolve() == ledger.resolve() or (queue is not None and out.resolve() == Path(queue).resolve()):
            raise ValueError("refusing to write the index over the ledger or queue")
        out.write_text(content, encoding="utf-8", newline="\n")
    if ledger.read_bytes() != ledger_bytes:
        raise RuntimeError("ledger changed during read-only index generation")
    return {
        "rulings": len(rulings),
        "active": sum(1 for r in rulings if r["JOB_ID"] not in superseded),
        "ledger_sha256": ledger_sha,
        "index": content,
        "out": str(out) if out else None,
        "queue_audit": audit,
    }
