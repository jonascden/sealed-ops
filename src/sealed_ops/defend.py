"""Attack/Defend revision-control verification for sealed-ops packets."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

from sealed_ops.packet import hash_file

ATTACK_ID_RE = re.compile(r"^ATTACK-[A-Za-z0-9._-]+$")
DEFEND_ID_RE = re.compile(r"^DEFEND-[A-Za-z0-9._-]+$")
FINDING_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
DRIVE_RE = re.compile(r"^[A-Za-z]:")

SEVERITIES = ("critical", "high", "medium", "low")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
DISPOSITIONS = ("mitigated", "partial", "accepted-risk", "wont-fix", "deferred")
RESIDUAL_RISKS = ("none", "low", "medium", "high", "critical")
VERDICTS = ("MITIGATED", "PARTIAL", "ACCEPTED-RISK", "FAIL")
PLACEHOLDER_IDENTITIES = frozenset({"", "unknown", "tbd", "n/a", "none", "self"})
SELF_CITATION_NAMES = frozenset({"attack.md", "defend.md", "attack.json", "defend.json"})

ATTACK_ALLOWED_KEYS = frozenset({
    "attack_id", "packet", "worker", "attacker", "metrics_sha256",
    "prereg_sha256", "timestamp", "findings", "notes",
})
ATTACK_REQUIRED_KEYS = (
    "attack_id", "packet", "worker", "attacker", "metrics_sha256",
    "prereg_sha256", "timestamp", "findings",
)
FINDING_ALLOWED_KEYS = frozenset({"id", "severity", "target", "claim", "repro_cmd"})
FINDING_REQUIRED_KEYS = ("id", "severity", "target", "claim")

DEFEND_ALLOWED_KEYS = frozenset({
    "defend_id", "packet", "defender", "responds_to", "attack_sha256",
    "timestamp", "dispositions", "posture_updates", "evidence_bindings",
    "verdict", "notes",
})
DEFEND_REQUIRED_KEYS = (
    "defend_id", "packet", "defender", "responds_to", "attack_sha256",
    "timestamp", "dispositions", "verdict",
)
DISP_ALLOWED_KEYS = frozenset({
    "attack_id", "disposition", "evidence_type", "evidence_sha256",
    "evidence_location", "residual_risk", "steering_note",
    "approved_by", "approval_ref",
})
DISP_REQUIRED_KEYS = ("attack_id", "disposition", "evidence_type")


class DefendParseError(ValueError):
    """Raised on IO, usage, or parse errors (maps to CLI exit code 2)."""


def _parse_utc_timestamp(ts: str) -> datetime | None:
    if not isinstance(ts, str) or not TIMESTAMP_RE.match(ts):
        return None
    try:
        dt = datetime.fromisoformat(ts[:-1] + "+00:00")
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise DefendParseError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _extract_fenced_block(text: str, tag: str, label: str) -> str:
    blocks: list[str] = []
    lines = text.split("\n")
    in_block = False
    cur: list[str] = []
    open_marker = f"```{tag}"
    for line in lines:
        stripped = line.rstrip(" \t")
        if not in_block:
            if stripped == open_marker:
                in_block = True
                cur = []
        else:
            if stripped == "```":
                blocks.append("\n".join(cur))
                in_block = False
                cur = []
            else:
                cur.append(line)
    if in_block:
        raise DefendParseError(f"{label}: unclosed ```{tag} fenced block")
    if len(blocks) == 0:
        raise DefendParseError(f"{label}: missing ```{tag} fenced JSON block")
    if len(blocks) > 1:
        raise DefendParseError(f"{label}: multiple ```{tag} fenced JSON blocks found ({len(blocks)})")
    return blocks[0]


def _load_record(path: Path, fence_tag: str, label: str) -> tuple[dict, bytes]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise DefendParseError(f"{label} not found: {path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DefendParseError(f"{label} must be a regular non-symlink file: {path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise DefendParseError(f"cannot read {label}: {path} ({exc})") from exc
    if b"\r" in raw:
        raise DefendParseError(f"{label} contains CR bytes (LF-only required): {path}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DefendParseError(f"{label} is not valid UTF-8: {path}") from exc

    if path.suffix.lower() == ".json":
        json_text = text
    else:
        json_text = _extract_fenced_block(text, fence_tag, label)

    try:
        data = json.loads(json_text, object_pairs_hook=_no_dup_pairs)
    except DefendParseError:
        raise
    except json.JSONDecodeError as exc:
        raise DefendParseError(f"{label}: invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise DefendParseError(f"{label}: top-level JSON value must be an object")
    return data, raw


def _resolve_packet_file(packet_root: Path, rel: str) -> tuple[Path | None, str | None]:
    """Resolve a packet-relative regular file strictly inside packet_root (no traversal, no symlinks)."""
    if not isinstance(rel, str) or not rel.strip():
        return None, "empty path"
    if "\x00" in rel:
        return None, "path contains NUL byte"
    if rel.startswith("/") or rel.startswith("\\") or DRIVE_RE.match(rel):
        return None, f"absolute path not allowed: {rel}"
    parts = re.split(r"[/\\]+", rel)
    if any(p == ".." for p in parts):
        return None, f"path traversal ('..') not allowed: {rel}"
    clean_parts = [p for p in parts if p not in ("", ".")]
    if not clean_parts:
        return None, f"invalid relative path: {rel}"

    cur = packet_root
    for part in clean_parts:
        cur = cur / part
        try:
            st = os.lstat(cur)
        except OSError:
            return None, f"file not found: {rel}"
        if stat.S_ISLNK(st.st_mode):
            return None, f"symlink not allowed: {rel}"

    try:
        st_final = os.lstat(cur)
    except OSError:
        return None, f"file not found: {rel}"
    if not stat.S_ISREG(st_final.st_mode):
        return None, f"not a regular file: {rel}"

    try:
        root_real = packet_root.resolve(strict=True)
        target_real = cur.resolve(strict=True)
        target_real.relative_to(root_real)
    except (OSError, ValueError):
        return None, f"path escapes packet root: {rel}"

    return target_real, None


def _is_remote_url(loc: str) -> bool:
    low = loc.strip().lower()
    return low.startswith("http://") or low.startswith("https://")


def _validate_attack_schema(data: dict, problems: list[str]) -> tuple[datetime | None, dict[str, dict], list[dict]]:
    for k in sorted(data.keys()):
        if k not in ATTACK_ALLOWED_KEYS:
            problems.append(f"attack schema: unknown field '{k}'")
    for req in ATTACK_REQUIRED_KEYS:
        if req not in data:
            problems.append(f"attack schema: missing required field '{req}'")

    aid = data.get("attack_id")
    if "attack_id" in data and (not isinstance(aid, str) or not ATTACK_ID_RE.match(aid)):
        problems.append("attack schema: attack_id must match ^ATTACK-[A-Za-z0-9._-]+$")

    if "packet" in data and not isinstance(data["packet"], str):
        problems.append("attack schema: packet must be a string")

    for role in ("worker", "attacker"):
        if role in data and (not isinstance(data[role], str) or len(data[role]) < 1):
            problems.append(f"attack schema: {role} must be a non-empty string")

    for hfield in ("metrics_sha256", "prereg_sha256"):
        if hfield in data and (not isinstance(data[hfield], str) or not SHA256_RE.match(data[hfield])):
            problems.append(f"attack schema: {hfield} must be 64 lowercase hex characters")

    attack_dt: datetime | None = None
    if "timestamp" in data:
        attack_dt = _parse_utc_timestamp(data["timestamp"])
        if attack_dt is None:
            problems.append("attack schema: timestamp must be valid UTC RFC3339 ending in Z")

    if "notes" in data and not isinstance(data["notes"], str):
        problems.append("attack schema: notes must be a string")

    findings_by_id: dict[str, dict] = {}
    valid_findings: list[dict] = []
    if "findings" in data:
        if not isinstance(data["findings"], list):
            problems.append("attack schema: findings must be an array")
        else:
            for idx, item in enumerate(data["findings"]):
                if not isinstance(item, dict):
                    problems.append(f"attack schema: findings[{idx}] must be an object")
                    continue
                for k in sorted(item.keys()):
                    if k not in FINDING_ALLOWED_KEYS:
                        problems.append(f"attack schema: findings[{idx}] unknown field '{k}'")
                for req in FINDING_REQUIRED_KEYS:
                    if req not in item:
                        problems.append(f"attack schema: findings[{idx}] missing required field '{req}'")
                fid = item.get("id")
                if "id" in item and (not isinstance(fid, str) or not FINDING_ID_RE.match(fid)):
                    problems.append(f"attack schema: findings[{idx}].id invalid")
                sev = item.get("severity")
                if "severity" in item and (not isinstance(sev, str) or sev not in SEVERITIES):
                    problems.append(f"attack schema: findings[{idx}].severity must be one of {list(SEVERITIES)}")
                for sfield in ("target", "claim"):
                    if sfield in item and (not isinstance(item[sfield], str) or len(item[sfield]) < 1):
                        problems.append(f"attack schema: findings[{idx}].{sfield} must be a non-empty string")
                if "repro_cmd" in item and not isinstance(item["repro_cmd"], str):
                    problems.append(f"attack schema: findings[{idx}].repro_cmd must be a string")
                if isinstance(fid, str) and FINDING_ID_RE.match(fid):
                    if fid in findings_by_id:
                        problems.append(f"attack schema: duplicate finding id '{fid}'")
                    else:
                        findings_by_id[fid] = item
                        valid_findings.append(item)
    return attack_dt, findings_by_id, valid_findings


def _validate_defend_schema(data: dict, problems: list[str]) -> tuple[datetime | None, list[dict]]:
    for k in sorted(data.keys()):
        if k not in DEFEND_ALLOWED_KEYS:
            problems.append(f"defend schema: unknown field '{k}'")
    for req in DEFEND_REQUIRED_KEYS:
        if req not in data:
            problems.append(f"defend schema: missing required field '{req}'")

    did = data.get("defend_id")
    if "defend_id" in data and (not isinstance(did, str) or not DEFEND_ID_RE.match(did)):
        problems.append("defend schema: defend_id must match ^DEFEND-[A-Za-z0-9._-]+$")

    if "packet" in data and not isinstance(data["packet"], str):
        problems.append("defend schema: packet must be a string")

    if "defender" in data and (not isinstance(data["defender"], str) or len(data["defender"]) < 1):
        problems.append("defend schema: defender must be a non-empty string")

    rto = data.get("responds_to")
    if "responds_to" in data and (not isinstance(rto, str) or not ATTACK_ID_RE.match(rto)):
        problems.append("defend schema: responds_to must match ^ATTACK-[A-Za-z0-9._-]+$")

    asha = data.get("attack_sha256")
    if "attack_sha256" in data and (not isinstance(asha, str) or not SHA256_RE.match(asha)):
        problems.append("defend schema: attack_sha256 must be 64 lowercase hex characters")

    defend_dt: datetime | None = None
    if "timestamp" in data:
        defend_dt = _parse_utc_timestamp(data["timestamp"])
        if defend_dt is None:
            problems.append("defend schema: timestamp must be valid UTC RFC3339 ending in Z")

    verdict = data.get("verdict")
    if "verdict" in data and (not isinstance(verdict, str) or verdict not in VERDICTS):
        problems.append(f"defend schema: verdict must be one of {list(VERDICTS)}")

    if "notes" in data and not isinstance(data["notes"], str):
        problems.append("defend schema: notes must be a string")

    if "posture_updates" in data:
        pu = data["posture_updates"]
        if not isinstance(pu, list) or not all(isinstance(x, str) for x in pu):
            problems.append("defend schema: posture_updates must be an array of strings")

    if "evidence_bindings" in data:
        eb = data["evidence_bindings"]
        if not isinstance(eb, dict):
            problems.append("defend schema: evidence_bindings must be an object")
        else:
            for k, v in sorted(eb.items()):
                if not isinstance(k, str) or not isinstance(v, str) or not SHA256_RE.match(v):
                    problems.append(f"defend schema: evidence_bindings['{k}'] must map to 64 lowercase hex")

    dispositions: list[dict] = []
    if "dispositions" in data:
        if not isinstance(data["dispositions"], list):
            problems.append("defend schema: dispositions must be an array")
        else:
            for idx, item in enumerate(data["dispositions"]):
                if not isinstance(item, dict):
                    problems.append(f"defend schema: dispositions[{idx}] must be an object")
                    continue
                for k in sorted(item.keys()):
                    if k not in DISP_ALLOWED_KEYS:
                        problems.append(f"defend schema: dispositions[{idx}] unknown field '{k}'")
                for req in DISP_REQUIRED_KEYS:
                    if req not in item:
                        problems.append(f"defend schema: dispositions[{idx}] missing required field '{req}'")
                if "attack_id" in item and (not isinstance(item["attack_id"], str) or not FINDING_ID_RE.match(item["attack_id"])):
                    problems.append(f"defend schema: dispositions[{idx}].attack_id invalid")
                if "disposition" in item and (not isinstance(item["disposition"], str) or item["disposition"] not in DISPOSITIONS):
                    problems.append(f"defend schema: dispositions[{idx}].disposition must be one of {list(DISPOSITIONS)}")
                if "evidence_type" in item and not isinstance(item["evidence_type"], str):
                    problems.append(f"defend schema: dispositions[{idx}].evidence_type must be a string")
                if "evidence_sha256" in item and (not isinstance(item["evidence_sha256"], str) or not SHA256_RE.match(item["evidence_sha256"])):
                    problems.append(f"defend schema: dispositions[{idx}].evidence_sha256 must be 64 lowercase hex characters")
                for sfield in ("evidence_location", "steering_note", "approved_by", "approval_ref"):
                    if sfield in item and not isinstance(item[sfield], str):
                        problems.append(f"defend schema: dispositions[{idx}].{sfield} must be a string")
                if "residual_risk" in item and (not isinstance(item["residual_risk"], str) or item["residual_risk"] not in RESIDUAL_RISKS):
                    problems.append(f"defend schema: dispositions[{idx}].residual_risk must be one of {list(RESIDUAL_RISKS)}")
                dispositions.append(item)

    return defend_dt, dispositions


def check_defend(
    packet: Path,
    attack_path: Path | None = None,
    defend_path: Path | None = None,
    worker_override: str | None = None,
    fail_on: str = "high",
    strict: bool = False,
    allow_critical_accepted_risk: bool = False,
) -> dict:
    """Validate Attack/Defend binding, identities, coverage, evidence, and verdict."""
    packet_root = Path(packet)
    if not packet_root.is_dir():
        raise DefendParseError(f"packet directory not found: {packet_root}")

    effective_fail_on = "low" if strict else (fail_on or "high").strip().lower()
    if effective_fail_on not in SEVERITY_RANK:
        raise DefendParseError(f"invalid --fail-on value: {fail_on!r} (expected one of {list(SEVERITIES)})")
    threshold = SEVERITY_RANK[effective_fail_on]

    atk_path = Path(attack_path) if attack_path else (packet_root / "ATTACK.md")
    dfd_path = Path(defend_path) if defend_path else (packet_root / "DEFEND.md")

    attack_data, attack_raw = _load_record(atk_path, "json-attack", "ATTACK")
    defend_data, _defend_raw = _load_record(dfd_path, "json-defend", "DEFEND")

    problems: list[str] = []

    # 1. Schema validation
    attack_dt, findings_by_id, valid_findings = _validate_attack_schema(attack_data, problems)
    defend_dt, dispositions = _validate_defend_schema(defend_data, problems)

    # 2. Transitive hash binding
    actual_attack_sha = hashlib.sha256(attack_raw).hexdigest()
    claimed_attack_sha = defend_data.get("attack_sha256", "")
    attack_hash_ok = isinstance(claimed_attack_sha, str) and claimed_attack_sha == actual_attack_sha
    if not attack_hash_ok:
        problems.append(
            f"attack_sha256 mismatch: defend claims {claimed_attack_sha!r}, actual {actual_attack_sha}"
        )

    if isinstance(defend_data.get("responds_to"), str) and isinstance(attack_data.get("attack_id"), str):
        if defend_data["responds_to"] != attack_data["attack_id"]:
            problems.append(
                f"responds_to mismatch: defend responds_to {defend_data['responds_to']!r} != attack_id {attack_data['attack_id']!r}"
            )

    metrics_ok = False
    metrics_path = packet_root / "METRICS.json"
    if not metrics_path.is_file():
        problems.append("METRICS.json missing in packet")
    else:
        actual_metrics_sha = hash_file(metrics_path, "sha256")
        claimed_metrics_sha = attack_data.get("metrics_sha256", "")
        if isinstance(claimed_metrics_sha, str) and claimed_metrics_sha == actual_metrics_sha:
            metrics_ok = True
        else:
            problems.append(
                f"metrics_sha256 mismatch: attack claims {claimed_metrics_sha!r}, actual {actual_metrics_sha}"
            )

    prereg_ok = False
    prereg_path = packet_root / "PREREG.md"
    if not prereg_path.is_file():
        problems.append("PREREG.md missing in packet")
    else:
        actual_prereg_sha = hash_file(prereg_path, "sha256")
        claimed_prereg_sha = attack_data.get("prereg_sha256", "")
        if isinstance(claimed_prereg_sha, str) and claimed_prereg_sha == actual_prereg_sha:
            prereg_ok = True
        else:
            problems.append(
                f"prereg_sha256 mismatch: attack claims {claimed_prereg_sha!r}, actual {actual_prereg_sha}"
            )

    ev_bindings_ok = True
    ev_bindings = defend_data.get("evidence_bindings")
    if isinstance(ev_bindings, dict):
        for rel_path, expected_sha in sorted(ev_bindings.items()):
            if not isinstance(rel_path, str) or not isinstance(expected_sha, str) or not SHA256_RE.match(expected_sha):
                ev_bindings_ok = False
                continue
            target, err = _resolve_packet_file(packet_root, rel_path)
            if err is not None or target is None:
                ev_bindings_ok = False
                problems.append(f"evidence_bindings['{rel_path}']: {err}")
            else:
                actual_sha = hash_file(target, "sha256")
                if actual_sha != expected_sha:
                    ev_bindings_ok = False
                    problems.append(
                        f"evidence_bindings['{rel_path}'] sha256 mismatch: claimed {expected_sha}, actual {actual_sha}"
                    )

    # 3. 3-way identity separation
    worker_val = worker_override if worker_override is not None else (
        attack_data.get("worker", "") if isinstance(attack_data.get("worker"), str) else ""
    )
    attacker_val = attack_data.get("attacker", "") if isinstance(attack_data.get("attacker"), str) else ""
    defender_val = defend_data.get("defender", "") if isinstance(defend_data.get("defender"), str) else ""

    norm_w = worker_val.strip().lower()
    norm_a = attacker_val.strip().lower()
    norm_d = defender_val.strip().lower()

    distinct = True
    for role_name, raw_val, norm_val in (
        ("worker", worker_val, norm_w),
        ("attacker", attacker_val, norm_a),
        ("defender", defender_val, norm_d),
    ):
        if norm_val in PLACEHOLDER_IDENTITIES:
            distinct = False
            problems.append(f"invalid or placeholder {role_name} identity: {raw_val!r}")

    if norm_a and norm_w and norm_a == norm_w:
        distinct = False
        problems.append(f"identity collision: attacker == worker ({attacker_val!r})")
    if norm_d and norm_w and norm_d == norm_w:
        distinct = False
        problems.append(f"identity collision: defender == worker ({defender_val!r})")
    if norm_d and norm_a and norm_d == norm_a:
        distinct = False
        problems.append(f"identity collision: defender == attacker ({defender_val!r})")

    # 4. Timestamp monotonicity
    if attack_dt is not None and defend_dt is not None:
        if defend_dt < attack_dt:
            problems.append(
                f"stale defend timestamp: DEFEND ({defend_data.get('timestamp')}) < ATTACK ({attack_data.get('timestamp')})"
            )

    # 5. 1:1 finding coverage
    blocking_findings = [
        f for f in valid_findings
        if isinstance(f.get("severity"), str) and SEVERITY_RANK.get(f["severity"], 0) >= threshold
    ]
    disp_by_id: dict[str, dict] = {}
    for d in dispositions:
        aid = d.get("attack_id")
        if not isinstance(aid, str):
            continue
        if aid in disp_by_id:
            problems.append(f"duplicate disposition for attack_id '{aid}'")
            continue
        disp_by_id[aid] = d
        if aid not in findings_by_id:
            problems.append(f"orphan disposition for unknown attack_id '{aid}'")

    unresolved_ids: list[str] = []
    for f in blocking_findings:
        fid = f["id"]
        if fid not in disp_by_id:
            unresolved_ids.append(fid)
            problems.append(f"missing disposition for {f['severity']} finding '{fid}'")

    # 6. Severity disposition gates & 7. Evidence integrity
    atk_resolved = atk_path.resolve()
    dfd_resolved = dfd_path.resolve()
    evidence_checked: dict[str, bool] = {}

    for aid, d in disp_by_id.items():
        finding = findings_by_id.get(aid)
        disp_kind = d.get("disposition")
        if finding is not None and isinstance(disp_kind, str):
            sev = finding.get("severity")
            res_risk = d.get("residual_risk", "") if isinstance(d.get("residual_risk"), str) else ""
            steer = d.get("steering_note", "") if isinstance(d.get("steering_note"), str) else ""
            approved_by = d.get("approved_by", "") if isinstance(d.get("approved_by"), str) else ""
            approval_ref = d.get("approval_ref", "") if isinstance(d.get("approval_ref"), str) else ""

            if sev == "critical":
                if disp_kind in ("wont-fix", "deferred"):
                    problems.append(f"critical finding '{aid}' cannot have disposition '{disp_kind}'")
                elif disp_kind == "accepted-risk":
                    if not allow_critical_accepted_risk:
                        problems.append(
                            f"critical finding '{aid}' cannot be accepted-risk without --allow-critical-accepted-risk"
                        )
                    if not res_risk.strip():
                        problems.append(f"critical accepted-risk finding '{aid}' requires non-empty residual_risk")
                    if not approved_by.strip() and not approval_ref.strip():
                        problems.append(
                            f"critical accepted-risk finding '{aid}' requires non-empty approved_by or approval_ref"
                        )
            elif sev == "high":
                if disp_kind in ("wont-fix", "deferred"):
                    if not res_risk.strip() or not steer.strip():
                        problems.append(
                            f"high finding '{aid}' with disposition '{disp_kind}' requires non-empty residual_risk and steering_note"
                        )

        if disp_kind in ("mitigated", "partial"):
            ev_ok = True
            ev_type = d.get("evidence_type", "")
            ev_loc = d.get("evidence_location", "")
            ev_sha = d.get("evidence_sha256", "")

            if not isinstance(ev_type, str) or not ev_type.strip():
                ev_ok = False
                problems.append(f"disposition '{aid}' ({disp_kind}) requires non-empty evidence_type")
            if not isinstance(ev_loc, str) or not ev_loc.strip():
                ev_ok = False
                problems.append(f"disposition '{aid}' ({disp_kind}) requires non-empty evidence_location")
            if not isinstance(ev_sha, str) or not SHA256_RE.match(ev_sha):
                ev_ok = False
                problems.append(f"disposition '{aid}' ({disp_kind}) requires valid 64-hex evidence_sha256")

            if isinstance(ev_loc, str) and ev_loc.strip():
                base_lower = Path(ev_loc.replace("\\", "/")).name.lower()
                if base_lower in SELF_CITATION_NAMES:
                    ev_ok = False
                    problems.append(f"self-citation rejected for '{aid}': evidence_location cannot point to '{ev_loc}'")
                elif not _is_remote_url(ev_loc):
                    target, err = _resolve_packet_file(packet_root, ev_loc)
                    if err is not None or target is None:
                        ev_ok = False
                        problems.append(f"disposition '{aid}' evidence_location invalid: {err}")
                    else:
                        if target == atk_resolved or target == dfd_resolved:
                            ev_ok = False
                            problems.append(
                                f"self-citation rejected for '{aid}': evidence_location resolves to ATTACK/DEFEND file"
                            )
                        elif isinstance(ev_sha, str) and SHA256_RE.match(ev_sha):
                            actual_ev_sha = hash_file(target, "sha256")
                            if actual_ev_sha != ev_sha:
                                ev_ok = False
                                problems.append(
                                    f"disposition '{aid}' evidence_sha256 mismatch for '{ev_loc}': claimed {ev_sha}, actual {actual_ev_sha}"
                                )
            evidence_checked[aid] = ev_ok

    # 8. Verdict inflation
    verdict = defend_data.get("verdict", "") if isinstance(defend_data.get("verdict"), str) else ""
    if verdict == "MITIGATED":
        for f in blocking_findings:
            d = disp_by_id.get(f["id"])
            if d is None or d.get("disposition") != "mitigated":
                problems.append(
                    f"verdict inflation: verdict MITIGATED requires all blocking findings to be mitigated (finding '{f['id']}')"
                )
                break
    elif verdict == "PARTIAL":
        has_mit_or_part = any(
            d.get("disposition") in ("mitigated", "partial") for d in disp_by_id.values()
        )
        if not has_mit_or_part:
            problems.append("verdict inflation: verdict PARTIAL requires at least one mitigated or partial disposition")
        for f in valid_findings:
            if f.get("severity") == "critical":
                d = disp_by_id.get(f["id"])
                if d is not None and d.get("disposition") in ("wont-fix", "deferred"):
                    problems.append(
                        f"verdict inflation: verdict PARTIAL cannot have critical finding '{f['id']}' as {d.get('disposition')}"
                    )
    elif verdict == "ACCEPTED-RISK":
        has_accepted = any(d.get("disposition") == "accepted-risk" for d in disp_by_id.values())
        if not has_accepted:
            problems.append("verdict inflation: verdict ACCEPTED-RISK requires at least one accepted-risk disposition")
    elif verdict == "FAIL":
        problems.append("defend verdict is FAIL")

    return {
        "evidence_checked": evidence_checked,
        "findings": {
            "blocking": len(blocking_findings),
            "dispositioned": len(blocking_findings) - len(unresolved_ids),
            "total": len(valid_findings),
            "unresolved_ids": unresolved_ids,
        },
        "hashes_checked": {
            "ATTACK": attack_hash_ok,
            "METRICS.json": metrics_ok,
            "PREREG.md": prereg_ok,
            "evidence_bindings": ev_bindings_ok,
        },
        "identities": {
            "attacker": attacker_val,
            "defender": defender_val,
            "distinct": distinct,
            "worker": worker_val,
        },
        "ok": len(problems) == 0,
        "problems": problems,
        "verdict": verdict,
    }
