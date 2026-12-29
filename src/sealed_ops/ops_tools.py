"""Operator tools for sealed-ops: lint, next, status, report, and role scaffolds."""
from __future__ import annotations

import json
import math
import os
import re
import stat
import time
from datetime import datetime, timezone
from pathlib import Path

from sealed_ops.defend import _load_record as _load_defend_record, check_defend
from sealed_ops.ledger import _parse_ts, base_job_id, parse_ledger, verify_ledger
from sealed_ops.packet import verify_packet

LINT_TEXT_EXTS = (".md", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".csv", ".tsv", ".py", ".go", ".sh", ".env", ".log", ".toml", ".ini", ".cfg")
from sealed_ops.synthesis import check_synthesis

VALID_ROLES = ("worker", "reviewer", "attacker", "defender", "synthesizer")

ROLE_SPECS: dict[str, tuple[list[str], list[str]]] = {
    "worker": (
        ["CLAIM", "METRICS.json", "RESULT.md", "evidence/*"],
        ["PREREG.md (after run starts)", "REVIEW.md", "ATTACK.md", "DEFEND.md", "SYNTHESIZER.md", "SHA256SUMS"],
    ),
    "reviewer": (
        ["REVIEW.md"],
        ["CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "ATTACK.md", "DEFEND.md", "SHA256SUMS"],
    ),
    "attacker": (
        ["ATTACK.md"],
        ["CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "REVIEW.md", "DEFEND.md", "SHA256SUMS"],
    ),
    "defender": (
        ["DEFEND.md", "evidence/*"],
        ["CLAIM", "PREREG.md", "METRICS.json", "REVIEW.md", "ATTACK.md", "SHA256SUMS"],
    ),
    "synthesizer": (
        ["SYNTHESIZER.md", "UNCERTAINTY_PROBES.md"],
        ["CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "REVIEW.md", "ATTACK.md", "DEFEND.md", "SHA256SUMS"],
    ),
}

DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB

PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
TOKEN_PREFIX_RE = re.compile(
    r"(?:"
    r"sk-[A-Za-z0-9_-]{20,}"
    r"|ghp_[A-Za-z0-9]{20,}"
    r"|gho_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|xox[baprs]-[A-Za-z0-9-]{10,}"
    r"|AIza[0-9A-Za-z_-]{30,}"
    r"|hf_[A-Za-z0-9]{20,}"
    r")"
)
SECRET_ASSIGN_RE = re.compile(
    r'(?i)\b[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\b\s*[:=]\s*["\']?([A-Za-z0-9+/=._-]{16,})["\']?'
)
PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
HOME_PATH_RE = re.compile(
    r"(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)"
)

PLACEHOLDER_SECRET_WORDS = (
    "redacted",
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "dummy",
    "fake",
    "test_only",
    "xxxx",
)

JOB_ID_RE = re.compile(r"^#\s*(?:CLAIM|PREREG)\s*:\s*([^\s]+)", re.IGNORECASE | re.MULTILINE)
WRITER_MD_RE = re.compile(r"^\s*-\s*Writer:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)
REVIEWER_MD_RE = re.compile(r"^\s*-\s*Reviewer:\s*([^(\n]+)", re.IGNORECASE | re.MULTILINE)
REVIEW_HDR_RE = re.compile(r"^([A-Z0-9_]+):\s*(.+?)\s*$", re.MULTILINE)

SKIP_WALK_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", "site"})


def render_role_md(role: str, job_id: str) -> str:
    role = role.strip().lower()
    if role not in ROLE_SPECS:
        raise ValueError(f"invalid role {role!r}; expected one of: {', '.join(VALID_ROLES)}")
    may_write, never_touch = ROLE_SPECS[role]
    lines = [
        f"# ROLE: {role} ({job_id})",
        "",
        "Role-scoped workspace contract. Separation of duties is enforced by sealed-ops gates.",
        "",
        "## May write",
        *[f"- `{p}`" for p in may_write],
        "",
        "## Must never touch",
        *[f"- `{p}`" for p in never_touch],
        "",
    ]
    return "\n".join(lines)


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        try:
            v = int(p)
        except ValueError:
            return False
        if v < 0 or v > 255:
            return False
    return True


def _is_text_file(rel: str, raw: bytes) -> bool:
    if b"\x00" in raw[:4096]:
        return False
    low = rel.lower()
    if low.endswith(LINT_TEXT_EXTS) or "/" not in low and low in ("claim", "sha256sums", "md5sums"):
        return True
    try:
        raw.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def lint_packet(packet: Path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    """Scan a packet directory for secrets, private IPs, home paths, oversized files, and CR bytes."""
    packet = Path(packet)
    if not packet.is_dir():
        raise FileNotFoundError(f"packet directory not found: {packet}")
    if max_bytes < 1:
        raise ValueError("max_bytes must be >= 1")

    findings: list[dict] = []
    files_scanned = 0

    all_files: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(packet):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_WALK_DIRS)
        for fn in sorted(filenames):
            full = Path(dirpath) / fn
            rel = full.relative_to(packet).as_posix()
            all_files.append((rel, full))
    all_files.sort(key=lambda x: x[0])

    for rel, full in all_files:
        try:
            st = os.lstat(full)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        files_scanned += 1
        if st.st_size > max_bytes:
            findings.append({
                "file": rel,
                "line": 0,
                "message": f"file size {st.st_size} bytes exceeds max-bytes cap ({max_bytes})",
                "rule": "max-bytes",
            })
            continue
        try:
            raw = full.read_bytes()
        except OSError as exc:
            findings.append({
                "file": rel,
                "line": 0,
                "message": f"cannot read file: {exc}",
                "rule": "io-error",
            })
            continue
        if not _is_text_file(rel, raw):
            continue
        if b"\r" in raw:
            findings.append({
                "file": rel,
                "line": 0,
                "message": "file contains CR bytes (LF-only required)",
                "rule": "cr-bytes",
            })
        text = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "sealed-ops: lint-ignore" in line:
                continue
            if PEM_PRIVATE_KEY_RE.search(line):
                findings.append({
                    "file": rel,
                    "line": lineno,
                    "message": "private key PEM header detected",
                    "rule": "secret",
                })
            elif TOKEN_PREFIX_RE.search(line):
                findings.append({
                    "file": rel,
                    "line": lineno,
                    "message": "credential/token prefix detected",
                    "rule": "secret",
                })
            else:
                for m in SECRET_ASSIGN_RE.finditer(line):
                    val = m.group(1)
                    low_val = val.lower()
                    if any(w in low_val for w in PLACEHOLDER_SECRET_WORDS):
                        continue
                    if _shannon_entropy(val) >= 3.3:
                        findings.append({
                            "file": rel,
                            "line": lineno,
                            "message": "high-entropy secret assignment detected",
                            "rule": "secret",
                        })
                        break
            for ipm in PRIVATE_IP_RE.finditer(line):
                if _is_valid_ipv4(ipm.group(0)):
                    findings.append({
                        "file": rel,
                        "line": lineno,
                        "message": f"private IPv4 address detected: {ipm.group(0)}",
                        "rule": "private-ip",
                    })
                    break
            if HOME_PATH_RE.search(line):
                findings.append({
                    "file": rel,
                    "line": lineno,
                    "message": "absolute home directory path detected",
                    "rule": "home-path",
                })

    return {
        "files_scanned": files_scanned,
        "findings": findings,
        "max_bytes": max_bytes,
        "ok": len(findings) == 0,
        "packet": str(packet),
    }


def _read_text_safe(p: Path) -> str:
    if not p.is_file() or p.is_symlink():
        return ""
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _extract_packet_meta(packet: Path) -> dict:
    claim_txt = _read_text_safe(packet / "CLAIM")
    prereg_txt = _read_text_safe(packet / "PREREG.md")
    review_txt = _read_text_safe(packet / "REVIEW.md")

    job_id = ""
    for txt in (claim_txt, prereg_txt):
        m = JOB_ID_RE.search(txt)
        if m:
            job_id = m.group(1).strip()
            break
    if not job_id:
        job_id = packet.name or "JOB-001"

    roles: dict[str, str] = {}
    for txt in (claim_txt, prereg_txt):
        wm = WRITER_MD_RE.search(txt)
        if wm and "writer" not in roles:
            roles["writer"] = wm.group(1).strip()
    rm = REVIEWER_MD_RE.search(prereg_txt)
    if rm:
        roles["reviewer"] = rm.group(1).strip()

    verdict = ""
    writer_verdict = ""
    if review_txt:
        hdrs = dict(REVIEW_HDR_RE.findall(review_txt))
        if hdrs.get("VERDICT"):
            verdict = hdrs["VERDICT"].strip()
        if hdrs.get("WRITER"):
            roles["writer"] = hdrs["WRITER"].strip()
        if hdrs.get("REVIEWER"):
            roles["reviewer"] = hdrs["REVIEWER"].strip()
        if hdrs.get("WRITER_VERDICT"):
            writer_verdict = hdrs["WRITER_VERDICT"].strip().upper()

    for stem, tag, key_map in (
        ("ATTACK", "json-attack", [("worker", "writer"), ("attacker", "attacker")]),
        ("DEFEND", "json-defend", [("defender", "defender")]),
    ):
        for ext in (".md", ".json"):
            cand = packet / f"{stem}{ext}"
            if cand.is_file() and not cand.is_symlink():
                try:
                    rec, _ = _load_defend_record(cand, tag, stem)
                    for src_k, dst_k in key_map:
                        v = rec.get(src_k)
                        if isinstance(v, str) and v.strip():
                            roles[dst_k] = v.strip()
                except Exception:
                    pass
                break

    for ext in (".md", ".json"):
        cand = packet / f"SYNTHESIZER{ext}"
        if cand.is_file() and not cand.is_symlink():
            try:
                rec, _ = _load_defend_record(cand, "json-synthesizer", "SYNTHESIZER")
                v = rec.get("synthesizer")
                if isinstance(v, str) and v.strip():
                    roles["synthesizer"] = v.strip()
            except Exception:
                pass
            break

    return {
        "job_id": job_id,
        "roles": roles,
        "verdict": verdict,
        "writer_verdict": writer_verdict,
    }


def _has_sidecar(packet: Path, stem: str) -> bool:
    return (packet / f"{stem}.md").is_file() or (packet / f"{stem}.json").is_file()


def next_step(packet: Path) -> dict:
    """Return the single next command a packet needs with flags pre-filled."""
    packet = Path(packet)
    if not packet.is_dir():
        raise FileNotFoundError(f"packet directory not found: {packet}")

    pstr = str(packet)
    meta = _extract_packet_meta(packet)
    job_id = meta["job_id"]
    writer = meta["roles"].get("writer", "worker-agent")
    reviewer = meta["roles"].get("reviewer", "reviewer-agent")

    has_claim = (packet / "CLAIM").is_file()
    has_prereg = (packet / "PREREG.md").is_file()
    has_metrics = (packet / "METRICS.json").is_file()
    has_review = (packet / "REVIEW.md").is_file()
    has_attack = _has_sidecar(packet, "ATTACK")
    has_defend = _has_sidecar(packet, "DEFEND")
    has_probes = _has_sidecar(packet, "UNCERTAINTY_PROBES")
    has_synth = _has_sidecar(packet, "SYNTHESIZER")
    has_manifest = (packet / "SHA256SUMS").is_file() or (packet / "MD5SUMS").is_file()

    if not has_claim and not has_prereg:
        return {
            "command": f"sealed-ops init {pstr}",
            "job_id": job_id,
            "ok": True,
            "packet": pstr,
            "reason": "packet directory has no CLAIM or PREREG.md",
            "stage": "scaffolded",
        }
    if not has_metrics:
        return {
            "command": f"sealed-ops prereg {pstr}/PREREG.md --ledger LANE-LEDGER.md --job-id {job_id}-PREREG --owner {writer}",
            "job_id": job_id,
            "ok": True,
            "packet": pstr,
            "reason": "PREREG.md present; log prereg commitment and produce METRICS.json",
            "stage": "scaffolded",
        }
    if not has_review:
        return {
            "command": f"sealed-ops review-gate --metrics {pstr}/METRICS.json --gates {pstr}/PREREG.md --writer {writer} --reviewer {reviewer} --out {pstr}/REVIEW.md",
            "job_id": job_id,
            "ok": True,
            "packet": pstr,
            "reason": "METRICS.json present; run independent review-gate to produce REVIEW.md",
            "stage": "preregistered",
        }
    if has_attack and not has_defend:
        return {
            "command": f"sealed-ops defend-check {pstr} --json",
            "job_id": job_id,
            "ok": True,
            "packet": pstr,
            "reason": "ATTACK present without DEFEND; write DEFEND.md and run defend-check",
            "stage": "reviewed",
        }
    if has_attack and has_defend:
        try:
            drep = check_defend(packet)
            if not drep["ok"]:
                return {
                    "command": f"sealed-ops defend-check {pstr} --json",
                    "job_id": job_id,
                    "ok": True,
                    "packet": pstr,
                    "reason": "defend-check has unresolved blocking findings or hash mismatches",
                    "stage": "reviewed",
                }
        except Exception:
            return {
                "command": f"sealed-ops defend-check {pstr} --json",
                "job_id": job_id,
                "ok": True,
                "packet": pstr,
                "reason": "defend-check failed to parse ATTACK/DEFEND",
                "stage": "reviewed",
            }
    if has_probes or has_synth:
        try:
            srep = check_synthesis(packet)
            if not srep["ok"]:
                return {
                    "command": f"sealed-ops synthesis-check {pstr} --json",
                    "job_id": job_id,
                    "ok": True,
                    "packet": pstr,
                    "reason": "synthesis-check failed",
                    "stage": "defended" if has_defend else "reviewed",
                }
        except Exception:
            return {
                "command": f"sealed-ops synthesis-check {pstr} --json",
                "job_id": job_id,
                "ok": True,
                "packet": pstr,
                "reason": "synthesis-check failed to parse sidecars",
                "stage": "defended" if has_defend else "reviewed",
            }

    if not has_manifest:
        lrep = lint_packet(packet)
        stage = "defended" if has_defend else "reviewed"
        if not lrep["ok"]:
            return {
                "command": f"sealed-ops lint {pstr} --json",
                "job_id": job_id,
                "ok": True,
                "packet": pstr,
                "reason": f"security lint found {len(lrep['findings'])} issue(s) before seal",
                "stage": stage,
            }
        return {
            "command": f"sealed-ops seal {pstr}",
            "job_id": job_id,
            "ok": True,
            "packet": pstr,
            "reason": "packet ready to seal into SHA256SUMS",
            "stage": stage,
        }

    extra_flags = ""
    if has_attack and has_defend:
        extra_flags += " --require-defend"
    if has_synth:
        extra_flags += " --require-synthesis"

    vrep = verify_packet(
        packet,
        require_review_only=True,
        require_defend=(has_attack and has_defend),
        require_synthesis=has_synth,
    )
    if not vrep["ok"]:
        return {
            "command": f"sealed-ops verify {pstr} --require-review-only{extra_flags}",
            "job_id": job_id,
            "ok": True,
            "packet": pstr,
            "reason": f"sealed packet failed verify ({len(vrep['problems'])} problem(s))",
            "stage": "sealed",
        }
    return {
        "command": f'sealed-ops ledger-append LANE-LEDGER.md --job-id {job_id}-CLOSE --owner human-approver --status PASS --notes "verified {pstr}"',
        "job_id": job_id,
        "ok": True,
        "packet": pstr,
        "reason": "packet verified; ready for human promotion and ledger close",
        "stage": "verified",
    }


def _newest_mtime(packet: Path) -> float:
    newest = 0.0
    for dirpath, dirnames, filenames in os.walk(packet):
        dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
        for fn in filenames:
            try:
                st = os.lstat(Path(dirpath) / fn)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_mtime > newest:
                newest = st.st_mtime
    return newest


def fleet_status(root: Path, *, ledger_path: Path | None = None) -> dict:
    """Walk every packet directory under root and emit fleet status + optional ledger state."""
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f"root directory not found: {root}")

    ledger_info: dict | None = None
    if ledger_path is not None:
        lrep = verify_ledger(Path(ledger_path))
        ledger_info = {
            "head_sha256": lrep.get("head_sha256"),
            "ok": lrep["ok"],
            "path": str(ledger_path),
            "problems": lrep["problems"],
            "rows": lrep["rows"],
        }

    packet_dirs: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_WALK_DIRS)
        fset = set(filenames)
        if "CLAIM" in fset or "PREREG.md" in fset:
            packet_dirs.append(Path(dirpath))

    now = time.time()
    rows: list[dict] = []
    by_stage: dict[str, int] = {}
    with_problems = 0

    for pdir in sorted(packet_dirs, key=lambda p: p.relative_to(root).as_posix()):
        rel = pdir.relative_to(root).as_posix()
        meta = _extract_packet_meta(pdir)
        nxt = next_step(pdir)
        has_attack = _has_sidecar(pdir, "ATTACK")
        has_defend = _has_sidecar(pdir, "DEFEND")
        has_synth = _has_sidecar(pdir, "SYNTHESIZER")
        has_manifest = (pdir / "SHA256SUMS").is_file() or (pdir / "MD5SUMS").is_file()

        problems: list[str] = []
        if has_manifest:
            vrep = verify_packet(
                pdir,
                require_review_only=True,
                require_defend=(has_attack and has_defend),
                require_synthesis=has_synth,
            )
            problems.extend(vrep["problems"])
        else:
            if has_attack and has_defend:
                try:
                    drep = check_defend(pdir)
                    problems.extend(drep["problems"])
                except Exception as exc:
                    problems.append(f"defend-check: {exc}")
            if has_synth:
                try:
                    srep = check_synthesis(pdir)
                    problems.extend(srep["problems"])
                except Exception as exc:
                    problems.append(f"synthesis-check: {exc}")

        newest = _newest_mtime(pdir)
        age_seconds = max(0, int(now - newest)) if newest > 0 else 0
        stage = nxt["stage"]
        by_stage[stage] = by_stage.get(stage, 0) + 1
        if problems:
            with_problems += 1

        rows.append({
            "age_seconds": age_seconds,
            "job_id": meta["job_id"],
            "next_step": nxt["command"],
            "path": rel,
            "problems": problems,
            "roles": meta["roles"],
            "stage": stage,
            "verdict": meta["verdict"],
        })

    ok = (ledger_info["ok"] if ledger_info is not None else True) and (with_problems == 0)
    return {
        "ledger": ledger_info,
        "ok": ok,
        "packets": rows,
        "root": str(root),
        "summary": {
            "by_stage": by_stage,
            "total": len(rows),
            "with_problems": with_problems,
        },
    }


def format_status_md(rep: dict) -> str:
    lines = [f"# sealed-ops fleet status (`{rep['root']}`)", ""]
    if rep.get("ledger") is not None:
        lg = rep["ledger"]
        lines.append(
            f"- Ledger: `{lg['path']}` ({lg['rows']} rows, chain={'PASS' if lg['ok'] else 'FAIL'}, head=`{lg['head_sha256'] or '-'}`)"
        )
    lines.append(
        f"- Packets: {rep['summary']['total']} total, {rep['summary']['with_problems']} with problems"
    )
    lines.append("")
    lines.append("| Path | Job ID | Stage | Verdict | Roles | Age (s) | Problems | Next Step |")
    lines.append("| --- | --- | --- | --- | --- | ---: | ---: | --- |")
    for p in rep["packets"]:
        rstr = ", ".join(f"{k}={v}" for k, v in sorted(p["roles"].items())) or "-"
        lines.append(
            f"| {p['path']} | {p['job_id']} | {p['stage']} | {p['verdict'] or '-'} | {rstr} | {p['age_seconds']} | {len(p['problems'])} | `{p['next_step']}` |"
        )
    lines.append("")
    return "\n".join(lines)


def _parse_since(since: str) -> datetime:
    s = since.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return datetime.fromisoformat(s + "T00:00:00+00:00").astimezone(timezone.utc)
    dt = _parse_ts(s)
    if dt is None:
        raise ValueError(f"invalid --since UTC date/timestamp: {since!r} (use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ)")
    return dt


METRIC_DEFINITIONS = {
    "first_pass_gate_rate": "Fraction of base job IDs with at least 1 PASS/FAIL outcome row whose first chronological outcome is PASS (null if 0 jobs).",
    "review_rejection_rate": "Fraction of all PASS/FAIL rows whose status is FAIL (null if 0 PASS/FAIL rows).",
    "attack_findings_by_severity": "Count of ATTACK findings by severity across packets under --packets (null if --packets not provided).",
    "median_prereg_to_close_seconds": "Median elapsed seconds between a base job ID's first PREREG row (-PREREG suffix or status PREREG) and its closing row (-CLOSE suffix or terminal PASS/CLOSED/PROMOTED after PREREG) (null if 0 paired jobs).",
    "reopen_count": "Number of base job IDs that had a FAIL/HOLD/REOPEN row followed chronologically by another row for the same base job ID.",
    "reviewer_catch_rate": "Among packets under --packets where writer claimed PASS (REVIEW.md WRITER_VERDICT: PASS), fraction where REVIEW.md VERDICT is FAIL (null if --packets not provided or 0 derivable packets).",
}


def ledger_report(
    ledger_path: Path,
    *,
    since: str | None = None,
    packets_root: Path | None = None,
) -> dict:
    """Compute effectiveness metrics from a hash-chained ledger and optional packets root."""
    ledger_path = Path(ledger_path)
    if not ledger_path.is_file():
        raise FileNotFoundError(f"ledger not found: {ledger_path}")

    since_dt = _parse_since(since) if since else None
    text = ledger_path.read_text(encoding="utf-8")
    all_rows = parse_ledger(text)

    rows: list[dict] = []
    for r in all_rows:
        dt = _parse_ts(r["TIMESTAMP"])
        if since_dt is not None:
            if dt is None or dt < since_dt:
                continue
        rows.append(r)

    rows_by_status: dict[str, int] = {}
    rows_by_owner: dict[str, int] = {}
    by_base: dict[str, list[dict]] = {}

    pass_fail_total = 0
    fail_total = 0

    for r in rows:
        st = r["STATUS"].strip().upper()
        ow = r["OWNER"].strip()
        rows_by_status[st] = rows_by_status.get(st, 0) + 1
        rows_by_owner[ow] = rows_by_owner.get(ow, 0) + 1
        if st in ("PASS", "FAIL"):
            pass_fail_total += 1
            if st == "FAIL":
                fail_total += 1
        b = re.sub(r"-(?:PREREG|CLOSE|REVIEW|AUDIT|REOPEN|RETRY\d*)$", "", base_job_id(r["JOB_ID"]), flags=re.IGNORECASE)
        by_base.setdefault(b, []).append(r)

    first_pass_jobs = 0
    outcome_jobs = 0
    durations: list[float] = []
    reopen_count = 0

    for b, brows in by_base.items():
        first_outcome = None
        prereg_dt: datetime | None = None
        close_dt: datetime | None = None
        saw_fail_like = False
        reopened = False

        for r in brows:
            st = r["STATUS"].strip().upper()
            jid = r["JOB_ID"].strip().upper()
            dt = _parse_ts(r["TIMESTAMP"])

            if saw_fail_like and not reopened:
                reopened = True

            if st in ("PASS", "FAIL") and first_outcome is None:
                first_outcome = st
            if st in ("FAIL", "HOLD", "REOPEN"):
                saw_fail_like = True

            if prereg_dt is None and (jid.endswith("-PREREG") or st == "PREREG") and dt is not None:
                prereg_dt = dt
            elif prereg_dt is not None and dt is not None and dt >= prereg_dt:
                if jid.endswith("-CLOSE") or st in ("PASS", "CLOSED", "PROMOTED"):
                    close_dt = dt

        if first_outcome is not None:
            outcome_jobs += 1
            if first_outcome == "PASS":
                first_pass_jobs += 1
        if prereg_dt is not None and close_dt is not None:
            durations.append((close_dt - prereg_dt).total_seconds())
        if reopened:
            reopen_count += 1

    first_pass_rate = round(first_pass_jobs / outcome_jobs, 4) if outcome_jobs > 0 else None
    rejection_rate = round(fail_total / pass_fail_total, 4) if pass_fail_total > 0 else None

    median_close: int | None = None
    if durations:
        durations.sort()
        n = len(durations)
        if n % 2 == 1:
            median_close = int(round(durations[n // 2]))
        else:
            median_close = int(round((durations[n // 2 - 1] + durations[n // 2]) / 2.0))

    attack_findings: dict[str, int] | None = None
    reviewer_catch_rate: float | None = None

    if packets_root is not None:
        proot = Path(packets_root)
        if not proot.is_dir():
            raise FileNotFoundError(f"packets directory not found: {proot}")
        attack_findings = {"critical": 0, "high": 0, "low": 0, "medium": 0}
        writer_claimed_pass = 0
        reviewer_caught = 0
        for dirpath, dirnames, filenames in os.walk(proot):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_WALK_DIRS)
            pdir = Path(dirpath)
            fset = set(filenames)
            if "CLAIM" not in fset and "PREREG.md" not in fset:
                continue
            for ext in (".md", ".json"):
                ac = pdir / f"ATTACK{ext}"
                if ac.is_file() and not ac.is_symlink():
                    try:
                        rec, _ = _load_defend_record(ac, "json-attack", "ATTACK")
                        for f in rec.get("findings", []):
                            if isinstance(f, dict):
                                sev = str(f.get("severity", "")).lower()
                                if sev in attack_findings:
                                    attack_findings[sev] += 1
                    except Exception:
                        pass
                    break
            meta = _extract_packet_meta(pdir)
            if meta["writer_verdict"] == "PASS" and meta["verdict"]:
                writer_claimed_pass += 1
                if meta["verdict"].upper() == "FAIL":
                    reviewer_caught += 1
        if writer_claimed_pass > 0:
            reviewer_catch_rate = round(reviewer_caught / writer_claimed_pass, 4)

    return {
        "attack_findings_by_severity": attack_findings,
        "first_pass_gate_rate": first_pass_rate,
        "ledger": str(ledger_path),
        "median_prereg_to_close_seconds": median_close,
        "metric_definitions": METRIC_DEFINITIONS,
        "reopen_count": reopen_count,
        "review_rejection_rate": rejection_rate,
        "reviewer_catch_rate": reviewer_catch_rate,
        "rows_by_owner": rows_by_owner,
        "rows_by_status": rows_by_status,
        "rows_total": len(rows),
        "since": since,
    }


def format_report_md(rep: dict) -> str:
    def _pct(v: float | None) -> str:
        return f"{v * 100:.1f}%" if v is not None else "n/a"

    lines = [
        f"# sealed-ops effectiveness report (`{rep['ledger']}`)",
        "",
        f"- Rows analyzed: **{rep['rows_total']}**" + (f" (since `{rep['since']}`)" if rep.get("since") else ""),
        f"- First-pass gate rate: **{_pct(rep['first_pass_gate_rate'])}**",
        f"- Review rejection rate: **{_pct(rep['review_rejection_rate'])}**",
        f"- Reviewer catch rate: **{_pct(rep['reviewer_catch_rate'])}**",
        f"- Median prereg-to-close (s): **{rep['median_prereg_to_close_seconds'] if rep['median_prereg_to_close_seconds'] is not None else 'n/a'}**",
        f"- Reopen / redo count: **{rep['reopen_count']}**",
        "",
        "## Rows by status",
    ]
    for k, v in sorted(rep["rows_by_status"].items()):
        lines.append(f"- `{k}`: {v}")
    lines.append("")
    lines.append("## Rows by owner")
    for k, v in sorted(rep["rows_by_owner"].items()):
        lines.append(f"- `{k}`: {v}")
    if rep.get("attack_findings_by_severity") is not None:
        lines.append("")
        lines.append("## Attack findings by severity")
        for k in ("critical", "high", "medium", "low"):
            lines.append(f"- `{k}`: {rep['attack_findings_by_severity'].get(k, 0)}")
    lines.append("")
    return "\n".join(lines)
