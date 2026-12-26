"""in-toto Statement v1 attestations and optional OpenSSH signing/verification."""
from __future__ import annotations

import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from sealed_ops.packet import hash_file

IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SEALED_OPS_PREDICATE_TYPE = "https://github.com/jonascden/sealed-ops/attestation/review/v1"
SSH_SIGN_NAMESPACE = "sealed-ops"


class AttestationError(Exception):
    """Raised when attestation creation or signing fails."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_review_metadata(review_text: str) -> dict[str, str | None]:
    """Extract Writer, Reviewer, Verdict, and recorded SHA-256 hashes from REVIEW.md."""
    meta: dict[str, str | None] = {
        "writer": None,
        "reviewer": None,
        "verdict": None,
        "metrics_sha256": None,
        "prereg_sha256": None,
        "gates_sha256": None,
    }
    for line in review_text.splitlines():
        s = line.strip()
        m = re.match(r"^-\s*Writer:\s*(.+?)\s*$", s)
        if m and meta["writer"] is None:
            meta["writer"] = re.sub(r"\s*\((?:claimed|verdict)\s+[^)]+\)\s*$", "", m.group(1)).strip()
            continue
        m = re.match(r"^-\s*Reviewer:\s*(.+?)\s*$", s)
        if m and meta["reviewer"] is None:
            meta["reviewer"] = re.sub(r"\s*\((?:claimed|verdict)\s+[^)]+\)\s*$", "", m.group(1)).strip()
            continue
        m = re.match(r"^VERDICT:\s*([A-Za-z0-9_-]+)\s*$", s)
        if m:
            meta["verdict"] = m.group(1).upper()
            continue
        m = re.match(r"^(?:-\s*)?METRICS_SHA256:\s*([0-9a-fA-F]{64})\s*$", s)
        if m:
            meta["metrics_sha256"] = m.group(1).lower()
            continue
        m = re.match(r"^(?:-\s*)?PREREG_SHA256:\s*([0-9a-fA-F]{64})\s*$", s)
        if m:
            meta["prereg_sha256"] = m.group(1).lower()
            continue
        m = re.match(r"^(?:-\s*)?GATES_SHA256:\s*([0-9a-fA-F]{64})\s*$", s)
        if m:
            meta["gates_sha256"] = m.group(1).lower()
            continue
    return meta

def create_attestation(
    packet: Path,
    out: Path | None = None,
    writer: str | None = None,
    reviewer: str | None = None,
    verdict: str | None = None,
    ledger_head: str | None = None,
    sign_key: Path | None = None,
    timestamp: str | None = None,
) -> dict:
    """Create an in-toto Statement v1 JSON attestation over a sealed packet."""
    packet = Path(packet)
    if not packet.is_dir():
        raise FileNotFoundError(f"packet directory not found: {packet}")

    for req in ("SHA256SUMS", "METRICS.json", "REVIEW.md"):
        if not (packet / req).is_file():
            raise AttestationError(f"cannot attest; required file missing: {req}")

    review_meta = parse_review_metadata((packet / "REVIEW.md").read_text(encoding="utf-8", errors="replace"))
    eff_writer = (writer or review_meta["writer"] or "").strip()
    eff_reviewer = (reviewer or review_meta["reviewer"] or "").strip()
    eff_verdict = (verdict or review_meta["verdict"] or "").strip().upper()
    if not eff_writer:
        raise AttestationError("writer not found in REVIEW.md and not passed via --writer")
    if not eff_reviewer:
        raise AttestationError("reviewer not found in REVIEW.md and not passed via --reviewer")
    if not eff_verdict:
        raise AttestationError("verdict not found in REVIEW.md and not passed via --verdict")

    subject_files = ["METRICS.json", "REVIEW.md", "SHA256SUMS"]
    if (packet / "PREREG.md").is_file():
        subject_files.append("PREREG.md")
    subject_files.sort()

    subjects = [
        {"name": rel, "digest": {"sha256": hash_file(packet / rel, "sha256")}}
        for rel in subject_files
    ]

    predicate: dict[str, str] = {
        "packet_dir": packet.name,
        "writer": eff_writer,
        "reviewer": eff_reviewer,
        "verdict": eff_verdict,
        "created_at_utc": timestamp or _utc_now(),
    }
    if ledger_head:
        lh = ledger_head.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", lh):
            raise AttestationError(f"invalid --ledger-head sha256: {ledger_head!r}")
        predicate["ledger_head_sha256"] = lh

    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": SEALED_OPS_PREDICATE_TYPE,
        "predicate": predicate,
    }

    out_path = Path(out) if out is not None else (packet / "ATTESTATION.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(statement, indent=2) + "\n"
    out_path.write_text(payload, encoding="utf-8", newline="\n")

    sig_path: Path | None = None
    if sign_key is not None:
        key_path = Path(sign_key)
        if not key_path.is_file():
            raise AttestationError(f"SSH signing key not found: {key_path}")
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "sign",
                "-f",
                str(key_path),
                "-n",
                SSH_SIGN_NAMESPACE,
                str(out_path),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise AttestationError(f"ssh-keygen sign failed (exit {proc.returncode}): {detail}")
        sig_path = Path(str(out_path) + ".sig")
        if not sig_path.is_file():
            raise AttestationError(f"expected signature file not produced: {sig_path}")

    return {
        "packet": str(packet),
        "attestation": str(out_path),
        "attestation_sha256": hash_file(out_path, "sha256"),
        "signature": str(sig_path) if sig_path else None,
        "signed": sig_path is not None,
        "subjects": len(subjects),
        "writer": eff_writer,
        "reviewer": eff_reviewer,
        "verdict": eff_verdict,
    }


def verify_attestation(
    packet: Path,
    require_signer: str,
    allowed_signers: Path | None,
    attestation_path: Path | None = None,
    require_verdict: str | None = None,
) -> tuple[dict, list[str]]:
    """Verify an SSH-signed in-toto attestation against packet files."""
    problems: list[str] = []
    att_path = Path(attestation_path) if attestation_path is not None else (packet / "ATTESTATION.json")
    sig_path = Path(str(att_path) + ".sig")
    info: dict = {
        "path": str(att_path),
        "signature": str(sig_path),
        "signer": require_signer,
        "signature_ok": False,
        "subjects_verified": 0,
    }

    if allowed_signers is None:
        problems.append("--allowed-signers is required when --require-signer is set")
        return info, problems
    allowed_path = Path(allowed_signers)
    if not allowed_path.is_file():
        problems.append(f"allowed-signers file not found: {allowed_path}")
        return info, problems
    if not att_path.is_file():
        problems.append(f"attestation file not found: {att_path}")
        return info, problems
    if not sig_path.is_file():
        problems.append(f"attestation signature file not found: {sig_path}")
        return info, problems

    att_bytes = att_path.read_bytes()
    try:
        proc = subprocess.run(
            [
                "ssh-keygen",
                "-Y",
                "verify",
                "-f",
                str(allowed_path),
                "-I",
                require_signer,
                "-n",
                SSH_SIGN_NAMESPACE,
                "-s",
                str(sig_path),
            ],
            input=att_bytes,
            capture_output=True,
        )
    except FileNotFoundError:
        problems.append("ssh-keygen not found on PATH; cannot verify SSH signature")
        return info, problems

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
        problems.append(f"SSH signature verification failed for signer {require_signer!r}: {detail}")
    else:
        info["signature_ok"] = True

    try:
        stmt = json.loads(att_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        problems.append(f"attestation JSON is invalid: {exc}")
        return info, problems

    if not isinstance(stmt, dict):
        problems.append("attestation must be a JSON object")
        return info, problems

    if stmt.get("_type") != IN_TOTO_STATEMENT_TYPE:
        problems.append(f"unexpected attestation _type: {stmt.get('_type')!r}")
    if stmt.get("predicateType") != SEALED_OPS_PREDICATE_TYPE:
        problems.append(f"unexpected attestation predicateType: {stmt.get('predicateType')!r}")

    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or not subjects:
        problems.append("attestation subject list is missing or empty")
        return info, problems

    subject_names: set[str] = set()
    verified_count = 0
    for item in subjects:
        if not isinstance(item, dict):
            problems.append("attestation subject entry must be an object")
            continue
        name = item.get("name")
        digest = item.get("digest", {})
        expected_sha = digest.get("sha256") if isinstance(digest, dict) else None
        if not isinstance(name, str) or not name or name.startswith("/") or ".." in name.split("/"):
            problems.append(f"attestation subject has unsafe name: {name!r}")
            continue
        if not isinstance(expected_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_sha):
            problems.append(f"attestation subject {name!r} has invalid sha256 digest")
            continue
        subject_names.add(name)
        target = packet / name
        if not target.is_file():
            problems.append(f"attested subject missing from packet: {name}")
            continue
        actual_sha = hash_file(target, "sha256")
        if actual_sha != expected_sha.lower():
            problems.append(f"attested subject sha256 mismatch: {name}")
        else:
            verified_count += 1

    if "SHA256SUMS" not in subject_names:
        problems.append("attestation subject must include SHA256SUMS")

    predicate = stmt.get("predicate")
    if isinstance(predicate, dict):
        att_verdict = predicate.get("verdict")
        if require_verdict and str(att_verdict or "").upper() != require_verdict.strip().upper():
            problems.append(
                f"attestation verdict mismatch: expected {require_verdict.strip().upper()}, got {att_verdict!r}"
            )
    else:
        problems.append("attestation predicate must be an object")

    info["subjects_verified"] = verified_count
    return info, problems
