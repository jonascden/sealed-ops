"""Sealed job packets: init, seal, and strictly read-only verification.

A packet is a directory holding the six-file deliverable schema::

    CLAIM  PREREG.md  METRICS.json  RESULT.md  REVIEW.md  SHA256SUMS (or MD5SUMS)

plus optional subdirectories and optional post-seal attestation sidecars
(ATTESTATION.json, ATTESTATION.json.sig). Verification never writes to the
packet and streams files in 1 MB chunks for both hashing and CR-byte checks.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from sealed_ops import REVIEW_ONLY_HEADER

CHUNK_SIZE = 1 << 20  # 1 MiB streaming buffer

NON_MANIFEST_REQUIRED = ("CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "REVIEW.md")
ALGO_SPECS = {
    "sha256": ("SHA256SUMS", 64),
    "md5": ("MD5SUMS", 32),
}
ALL_MANIFESTS = {spec[0] for spec in ALGO_SPECS.values()}
ATTESTATION_SIDECARS = {"ATTESTATION.json", "ATTESTATION.json.sig"}
TEXT_SUFFIXES = {".md", ".json", ".txt", ".csv", ".tsv", ".yaml", ".yml", ".toml", ""}
STRAY_NAMES = {".DS_Store", "Thumbs.db"}
STRAY_SUFFIXES = (".pyc", ".pyo", ".tmp", ".swp", "~")


def manifest_name(algo: str) -> str:
    algo = algo.lower()
    if algo not in ALGO_SPECS:
        raise ValueError(f"unsupported algorithm {algo!r}; expected 'sha256' or 'md5'")
    return ALGO_SPECS[algo][0]


def hash_file(path: Path, algo: str = "sha256") -> str:
    algo = algo.lower()
    if algo not in ALGO_SPECS:
        raise ValueError(f"unsupported algorithm {algo!r}")
    h = hashlib.new(algo)
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            h.update(chunk)
    return h.hexdigest()


def md5_file(path: Path) -> str:
    return hash_file(path, "md5")


def count_cr_bytes(path: Path) -> int:
    """Count CR (0x0d) bytes in a file by streaming in 1 MiB chunks."""
    total = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            total += chunk.count(b"\r")
    return total


def normalize_lf_file(path: Path) -> bool:
    """Normalize CRLF / CR to LF in a file using streaming chunks. Returns True if changed."""
    if count_cr_bytes(path) == 0:
        return False
    tmp = path.with_name(path.name + ".lf.tmp")
    try:
        with open(path, "rb") as src, open(tmp, "wb") as dst:
            pending_cr = False
            for chunk in iter(lambda: src.read(CHUNK_SIZE), b""):
                if pending_cr:
                    if chunk.startswith(b"\n"):
                        chunk = chunk[1:]
                    dst.write(b"\n")
                    pending_cr = False
                if chunk.endswith(b"\r"):
                    pending_cr = True
                    chunk = chunk[:-1]
                chunk = chunk.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
                dst.write(chunk)
            if pending_cr:
                dst.write(b"\n")
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp, path)
    except Exception:
        if tmp.exists():
            tmp.unlink()
        raise
    return True


def _walk_files(root: Path) -> tuple[list[str], list[str]]:
    """Return (relative file paths, problems) for everything under root."""
    files: list[str] = []
    problems: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for d in list(dirnames):
            full = Path(dirpath) / d
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                problems.append(f"symlink not allowed: {rel}")
                dirnames.remove(d)
            elif d == "__pycache__":
                problems.append(f"stray build artifact directory: {rel}")
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                problems.append(f"symlink not allowed: {rel}")
                continue
            files.append(rel)
    return files, problems


def is_stray(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    if "__pycache__" in parts:
        return True
    if name in STRAY_NAMES or name.startswith("._"):
        return True
    return name.endswith(STRAY_SUFFIXES)


def _is_text(rel: str) -> bool:
    return Path(rel).suffix.lower() in TEXT_SUFFIXES


def parse_manifest(data: bytes, algo: str = "sha256") -> tuple[dict[str, str], list[str]]:
    mname, hex_len = ALGO_SPECS[algo.lower()]
    line_re = re.compile(rf"^([0-9a-f]{{{hex_len}}})  (.+)$")
    problems: list[str] = []
    entries: dict[str, str] = {}
    cr_count = data.count(b"\r")
    if cr_count:
        problems.append(f"manifest contains {cr_count} CR byte(s); LF-only required")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return entries, problems + ["manifest is not valid UTF-8"]
    if text and not text.endswith("\n"):
        problems.append("manifest does not end with a newline")
    for lineno, line in enumerate(text.replace("\r", "").split("\n"), 1):
        if line == "":
            continue
        m = line_re.match(line)
        if not m:
            problems.append(f"manifest line {lineno} is malformed")
            continue
        digest, rel = m.group(1), m.group(2)
        if rel.startswith("/") or ".." in rel.split("/"):
            problems.append(f"manifest line {lineno} has unsafe path: {rel}")
            continue
        if rel == mname:
            problems.append("manifest must not list itself")
            continue
        if rel in entries:
            problems.append(f"manifest lists {rel} more than once")
            continue
        entries[rel] = digest
    return entries, problems


def load_pinned(spec: str) -> dict[str, str]:
    """Accept inline JSON or a path to a JSON file.

    Accepted shapes: {"path": "hex", ...},
    {"base": "dir", "files": {"path": "hex"}}, or
    [{"path": ..., "sha256"|"md5"|"hash": ...}].
    Hash algorithm is inferred per entry from hex length (64=sha256, 32=md5).
    """
    base = Path.cwd()
    if spec.lstrip().startswith(("{", "[")):
        data = json.loads(spec)
    else:
        p = Path(spec)
        base = p.resolve().parent
        data = json.loads(p.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "files" in data:
        if "base" in data:
            b = Path(data["base"])
            base = b if b.is_absolute() else base / b
        data = data["files"]
    out: dict[str, str] = {}
    if isinstance(data, list):
        pairs = []
        for item in data:
            digest = item.get("sha256") or item.get("hash") or item.get("md5")
            if digest is None:
                raise KeyError("pinned input entry missing sha256/hash/md5")
            pairs.append((item["path"], digest))
    elif isinstance(data, dict):
        pairs = list(data.items())
    else:
        raise ValueError("pinned inputs must be a JSON object or list")
    for path, digest in pairs:
        pp = Path(path)
        full = pp if pp.is_absolute() else base / pp
        out[str(full)] = str(digest).lower()
    return out


def parse_ext_caps(caps: list[str] | None) -> dict[str, int]:
    out: dict[str, int] = {}
    for cap in caps or []:
        if "=" not in cap:
            raise ValueError(f"bad --max-ext value {cap!r}; expected .ext=N")
        ext, n = cap.rsplit("=", 1)
        if not ext.startswith("."):
            ext = "." + ext
        out[ext.lower()] = int(n)
    return out


def init_packet(
    packet: Path,
    job_id: str | None = None,
    writer: str = "worker-role",
    reviewer: str = "independent-auditor",
    force: bool = False,
    role: str | None = None,
) -> dict:
    """Scaffold CLAIM, PREREG.md, METRICS.json, and RESULT.md in a packet directory."""
    packet = Path(packet)
    jid = job_id or packet.name or "JOB-001"
    templates = {
        "CLAIM": (
            f"{REVIEW_ONLY_HEADER}\n\n"
            f"# CLAIM: {jid}\n\n"
            f"- Writer: {writer}\n"
            "- Claim: <one sentence stating what this packet claims to have achieved>\n"
        ),
        "PREREG.md": (
            f"# PREREG: {jid}\n\n"
            "Written before the run. Do not edit gates after results exist; write a new versioned packet instead.\n\n"
            f"- Writer: {writer}\n"
            f"- Reviewer: {reviewer} (must differ from writer)\n"
            "- Promotion: human approval only\n\n"
            "```json-gates\n"
            "{\n"
            '  "gates": [\n'
            '    {"id": "G1-row-conservation", "metric": "row_count_delta", "op": "==", "limit": 0},\n'
            '    {"id": "G2-rejected-rows", "metric": "rejected_rows", "op": "<=", "limit": 0}\n'
            "  ]\n"
            "}\n"
            "```\n"
        ),
        "METRICS.json": (
            "{\n"
            '  "schema": "sealed-ops.metrics/v1",\n'
            '  "rows_in": 0,\n'
            '  "rows_out": 0,\n'
            '  "row_count_delta": 0,\n'
            '  "rejected_rows": 0\n'
            "}\n"
        ),
        "RESULT.md": (
            f"{REVIEW_ONLY_HEADER}\n\n"
            f"# Result: {jid}\n\n"
            "Report raw values matching METRICS.json. Do not round values to a gate boundary.\n\n"
            "Candidate output only. Release requires independent review and human approval.\n"
        ),
    }
    if role is not None:
        from sealed_ops.ops_tools import render_role_md

        templates["ROLE.md"] = render_role_md(role, jid)
    if not force:
        existing = [name for name in templates if (packet / name).exists()]
        if existing:
            raise FileExistsError(
                "refusing to overwrite existing file(s): " + ", ".join(existing) + " (pass --force to overwrite)"
            )
    packet.mkdir(parents=True, exist_ok=True)
    created = []
    for name, content in templates.items():
        (packet / name).write_text(content, encoding="utf-8", newline="\n")
        created.append(name)
    res: dict = {"packet": str(packet), "job_id": jid, "created": created}
    if role is not None:
        res["role"] = role.strip().lower()
    return res


def seal_packet(
    packet: Path,
    algo: str = "sha256",
    normalize_lf: bool = False,
    force: bool = False,
) -> dict:
    packet = Path(packet)
    algo = algo.lower()
    mname = manifest_name(algo)
    if not packet.is_dir():
        raise FileNotFoundError(f"packet directory not found: {packet}")
    manifest = packet / mname
    if manifest.exists() and not force:
        raise FileExistsError(
            f"packet already sealed ({mname} exists); sealed packets are immutable. "
            "Write a new versioned packet instead, or pass --force only for an unsealed draft."
        )
    files, problems = _walk_files(packet)
    files = [f for f in files if f != mname and f not in ATTESTATION_SIDECARS]
    missing = [f for f in NON_MANIFEST_REQUIRED if f not in files]
    if missing:
        raise ValueError("cannot seal; missing required file(s): " + ", ".join(missing))
    strays = [f for f in files if is_stray(f)]
    if strays or problems:
        raise ValueError("cannot seal; " + "; ".join(problems + [f"stray artifact: {s}" for s in strays]))

    normalized: list[str] = []
    cr_files: list[str] = []
    for rel in sorted(files):
        if _is_text(rel):
            n = count_cr_bytes(packet / rel)
            if n:
                if normalize_lf:
                    normalize_lf_file(packet / rel)
                    normalized.append(rel)
                else:
                    cr_files.append(f"{rel} ({n} CR byte(s))")
    if cr_files:
        raise ValueError(
            "cannot seal; CR bytes found in text file(s): "
            + ", ".join(cr_files)
            + " (LF-only required; hint: pass --normalize-lf to convert CRLF to LF before sealing)"
        )

    lines = [f"{hash_file(packet / rel, algo)}  {rel}\n" for rel in sorted(files)]
    data = "".join(lines).encode("utf-8")
    fd = os.open(manifest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o644)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    mhash = hashlib.new(algo, data).hexdigest()
    return {
        "packet": str(packet),
        "algo": algo,
        "manifest": mname,
        "files": len(files),
        "manifest_hash": mhash,
        "manifest_md5": hashlib.md5(data).hexdigest(),
        "normalized_files": normalized,
    }


def _infer_algo_from_digest(digest: str, default_algo: str) -> str:
    d = digest.strip().lower()
    if len(d) == 64:
        return "sha256"
    if len(d) == 32:
        return "md5"
    return default_algo


def _verify_review_binding(packet: Path, present: set[str], require_verdict: str) -> tuple[dict, list[str]]:
    """Verify REVIEW.md verdict and any recorded METRICS/PREREG/GATES SHA-256 bindings."""
    from sealed_ops.attest import parse_review_metadata

    problems: list[str] = []
    info: dict = {"expected_verdict": require_verdict.strip().upper(), "actual_verdict": None, "hashes_checked": {}}
    if "REVIEW.md" not in present:
        problems.append("cannot check --require-verdict: REVIEW.md missing")
        return info, problems

    review_text = (packet / "REVIEW.md").read_text(encoding="utf-8", errors="replace")
    meta = parse_review_metadata(review_text)
    actual_verdict = meta["verdict"]
    info["actual_verdict"] = actual_verdict
    expected_v = require_verdict.strip().upper()
    if not actual_verdict:
        problems.append("REVIEW.md missing VERDICT: line")
    elif actual_verdict != expected_v:
        problems.append(f"REVIEW.md verdict mismatch: expected {expected_v}, got {actual_verdict}")

    if meta["metrics_sha256"] is not None:
        if "METRICS.json" not in present:
            problems.append("REVIEW.md records METRICS_SHA256 but METRICS.json is missing")
        else:
            actual = hash_file(packet / "METRICS.json", "sha256")
            ok = actual == meta["metrics_sha256"]
            info["hashes_checked"]["METRICS.json"] = ok
            if not ok:
                problems.append(
                    f"REVIEW.md METRICS_SHA256 mismatch: recorded {meta['metrics_sha256']}, actual {actual}"
                )

    if meta["prereg_sha256"] is not None:
        if "PREREG.md" not in present:
            problems.append("REVIEW.md records PREREG_SHA256 but PREREG.md is missing")
        else:
            actual = hash_file(packet / "PREREG.md", "sha256")
            ok = actual == meta["prereg_sha256"]
            info["hashes_checked"]["PREREG.md"] = ok
            if not ok:
                problems.append(
                    f"REVIEW.md PREREG_SHA256 mismatch: recorded {meta['prereg_sha256']}, actual {actual}"
                )

    if meta["gates_sha256"] is not None:
        if "gates.json" in present:
            actual = hash_file(packet / "gates.json", "sha256")
            ok = actual == meta["gates_sha256"]
            info["hashes_checked"]["gates.json"] = ok
            if not ok:
                problems.append(
                    f"REVIEW.md GATES_SHA256 mismatch against gates.json: recorded {meta['gates_sha256']}, actual {actual}"
                )
        elif "PREREG.md" in present:
            prereg_text = (packet / "PREREG.md").read_text(encoding="utf-8", errors="replace")
            if "```json-gates" in prereg_text or "gates_json:" in prereg_text:
                actual = hash_file(packet / "PREREG.md", "sha256")
                ok = actual == meta["gates_sha256"]
                info["hashes_checked"]["GATES(PREREG.md)"] = ok
                if not ok:
                    problems.append(
                        f"REVIEW.md GATES_SHA256 mismatch against PREREG.md: recorded {meta['gates_sha256']}, actual {actual}"
                    )

    return info, problems


def verify_packet(
    packet: Path,
    algo: str = "sha256",
    require_review_only: bool = False,
    pinned_inputs: str | None = None,
    max_ext: list[str] | None = None,
    require_verdict: str | None = None,
    require_signer: str | None = None,
    allowed_signers: Path | None = None,
    attestation: Path | None = None,
    require_defend: bool = False,
    require_synthesis: bool = False,
) -> dict:
    """Verify a sealed packet. Strictly read-only and streaming."""
    packet = Path(packet)
    algo = algo.lower()
    mname = manifest_name(algo)
    report: dict = {
        "packet": str(packet),
        "algo": algo,
        "manifest": mname,
        "ok": False,
        "problems": [],
        "checksums": "0/0",
        "unlisted": [],
        "missing": [],
        "stray": [],
        "cr_bytes": 0,
        "pinned_inputs": [],
    }
    problems: list[str] = report["problems"]
    if not packet.is_dir():
        problems.append(f"packet directory not found: {packet}")
        return report

    files, walk_problems = _walk_files(packet)
    problems.extend(walk_problems)
    present = set(files)

    for req in (*NON_MANIFEST_REQUIRED, mname):
        if req not in present:
            problems.append(f"required file missing: {req}")

    strays = sorted(f for f in files if is_stray(f))
    report["stray"] = strays
    for s in strays:
        problems.append(f"stray build/OS artifact: {s}")

    # Streaming LF-only check on manifest and text files (excluding binary/detached sig).
    cr_total = 0
    for rel in sorted(files):
        if rel == "ATTESTATION.json.sig":
            continue
        if rel == mname or _is_text(rel):
            n = count_cr_bytes(packet / rel)
            if n:
                cr_total += n
                problems.append(f"CR bytes in {rel}: {n} (LF-only required)")
    report["cr_bytes"] = cr_total

    matched = 0
    total = 0
    if mname in present:
        entries, mproblems = parse_manifest((packet / mname).read_bytes(), algo=algo)
        problems.extend(mproblems)
        listed = set(entries)
        actual = present - {mname} - ATTESTATION_SIDECARS
        unlisted = sorted(actual - listed)
        missing = sorted(listed - actual)
        report["unlisted"] = unlisted
        report["missing"] = missing
        for u in unlisted:
            problems.append(f"unlisted file: {u}")
        for m in missing:
            problems.append(f"listed file missing: {m}")
        total = len(entries)
        for rel in sorted(listed & actual):
            if hash_file(packet / rel, algo) == entries[rel]:
                matched += 1
            else:
                problems.append(f"checksum mismatch: {rel}")
        report["checksums"] = f"{matched}/{total}"
        if total == 0:
            problems.append("manifest lists no files")

    caps = parse_ext_caps(max_ext)
    for ext, limit in caps.items():
        count = sum(1 for f in files if f.lower().endswith(ext))
        if count > limit:
            problems.append(f"extension cap exceeded: {ext} count {count} > {limit}")

    if require_review_only:
        carriers = [f for f in ("CLAIM", "RESULT.md", "REVIEW.md") if f in present]
        found = [
            f
            for f in carriers
            if REVIEW_ONLY_HEADER in (packet / f).read_text(encoding="utf-8", errors="replace")
        ]
        report["review_only_header_in"] = found
        if not found:
            problems.append(f"required non-promotion header missing: {REVIEW_ONLY_HEADER}")
        for f in ("RESULT.md", "REVIEW.md"):
            if f in present and f not in found:
                problems.append(f"non-promotion header missing from {f}")

    if require_verdict:
        rev_info, rev_problems = _verify_review_binding(packet, present, require_verdict)
        report["review_binding"] = rev_info
        problems.extend(rev_problems)

    if require_signer:
        from sealed_ops.attest import verify_attestation

        att_info, att_problems = verify_attestation(
            packet,
            require_signer=require_signer,
            allowed_signers=allowed_signers,
            attestation_path=attestation,
            require_verdict=require_verdict,
        )
        report["attestation"] = att_info
        problems.extend(att_problems)

    if require_defend:
        from sealed_ops.defend import DefendParseError, check_defend

        try:
            defend_rep = check_defend(packet)
        except (DefendParseError, OSError, ValueError) as exc:
            defend_rep = {
                "evidence_checked": {},
                "findings": {"blocking": 0, "dispositioned": 0, "total": 0, "unresolved_ids": []},
                "hashes_checked": {"ATTACK": False, "METRICS.json": False, "PREREG.md": False, "evidence_bindings": False},
                "identities": {"attacker": "", "defender": "", "distinct": False, "worker": ""},
                "ok": False,
                "problems": [str(exc)],
                "verdict": "",
            }
        report["defend_binding"] = defend_rep
        if not defend_rep["ok"]:
            for prob in defend_rep["problems"]:
                problems.append(f"defend-check: {prob}")

    if require_synthesis:
        from sealed_ops.synthesis import SynthesisParseError, check_synthesis

        try:
            synth_rep = check_synthesis(packet)
        except (SynthesisParseError, OSError, ValueError) as exc:
            synth_rep = {
                "hashes_checked": {},
                "identities": {
                    "attacker": "",
                    "defender": "",
                    "distinct": False,
                    "reviewer": "",
                    "synthesizer": "",
                    "worker": "",
                },
                "ok": False,
                "parse_status": "",
                "probes_verdict": "",
                "problems": [str(exc)],
                "retries_count": 0,
                "triggers": [],
                "verdict": "",
            }
        report["synthesis_binding"] = synth_rep
        if not synth_rep["ok"]:
            for prob in synth_rep["problems"]:
                problems.append(f"synthesis-check: {prob}")

    if pinned_inputs:
        try:
            pinned = load_pinned(pinned_inputs)
        except (OSError, ValueError, KeyError) as exc:
            problems.append(f"cannot load pinned inputs: {exc}")
            pinned = {}
        if not pinned:
            problems.append("pinned inputs list is empty")
        for path, expected in sorted(pinned.items()):
            p = Path(path)
            pin_algo = _infer_algo_from_digest(expected, algo)
            if not p.is_file():
                status = "MISSING"
                actual = None
            else:
                actual = hash_file(p, pin_algo)
                status = "UNCHANGED" if actual == expected else "MUTATED"
            report["pinned_inputs"].append(
                {"path": path, "algo": pin_algo, "expected": expected, "actual": actual, "status": status}
            )
            if status != "UNCHANGED":
                problems.append(f"pinned input {status.lower()}: {path}")

    report["ok"] = not problems
    return report
