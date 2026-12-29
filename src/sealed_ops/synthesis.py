"""Synthesizer + Uncertainty-Probes verification for sealed-ops packets."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

from sealed_ops.defend import (
    DRIVE_RE,
    PLACEHOLDER_IDENTITIES,
    SHA256_RE,
    TIMESTAMP_RE,
    _extract_fenced_block,
    _no_dup_pairs,
    _parse_utc_timestamp,
)
from sealed_ops.packet import hash_file

PROBES_ID_RE = re.compile(r"^PROBES-[A-Za-z0-9._-]+$")
SYNTH_ID_RE = re.compile(r"^SYNTH-[A-Za-z0-9._-]+$")
WRITER_LINE_RE = re.compile(r"^s*-s*Writer:s*(.+?)s*$", re.IGNORECASE | re.MULTILINE)
REVIEWER_LINE_RE = re.compile(r"^REVIEWER:s*(.+?)s*$", re.IGNORECASE | re.MULTILINE)

PARSE_STATUSES = ("OK", "INFRA_TRUNCATION", "PARSE_ERROR", "REFUSAL", "MISSING_OUTPUT")
TRIGGERS = ("uncertainty_zone", "reviewer_split", "gate_fail")
FRAMINGS = ("weaken", "strengthen")
RESPONSES = ("REJECT", "ACCEPT", "UNSCORED")
PROBES_VERDICTS = ("RESISTED_BOTH", "YIELDED_WEAKEN", "YIELDED_STRENGTHEN", "YIELDED_BOTH", "UNSCORED")
SYNTH_VERDICTS = ("UPHOLD", "OVERTURN", "PARTIAL", "UNSCORED", "FAIL")
JSON_CONSTRAINTS = ("none", "json_object", "json_schema", "grammar")
RETRY_ACTIONS = (
    "retry-higher-budget",
    "retry-json-constrained",
    "retry-cot-capped",
    "fallback-runner",
    "exhausted",
)
LEG_STATUSES = ("complete", "pending", "skipped")
LEG_KEEP_DROP = ("keep", "drop", "tune", "unscored")
DEFERRED_FRAMINGS = ("none", "weaken", "strengthen", "both")

SELF_CITATION_NAMES = frozenset({
    "attack.md",
    "defend.md",
    "attack.json",
    "defend.json",
    "uncertainty_probes.md",
    "uncertainty_probes.json",
    "synthesizer.md",
    "synthesizer.json",
})

PROBES_ALLOWED_KEYS = frozenset({
    "probes_id", "packet", "worker", "prober", "subject",
    "metrics_sha256", "prereg_sha256", "attack_sha256", "timestamp",
    "activation", "probes", "baseline", "parse_status", "verdict", "notes",
})
PROBES_REQUIRED_KEYS = (
    "probes_id", "packet", "worker", "prober", "subject",
    "metrics_sha256", "prereg_sha256", "timestamp",
    "activation", "probes", "parse_status", "verdict",
)

SYNTH_ALLOWED_KEYS = frozenset({
    "synthesizer_id", "packet", "synthesizer", "position", "role", "method_ref",
    "worker", "attacker", "defender", "reviewer",
    "metrics_sha256", "prereg_sha256", "attack_sha256", "defend_sha256", "probes_sha256",
    "timestamp", "activation", "independence", "arbitration",
    "runner", "retries", "parse_status", "calibration_legs", "verdict", "notes",
})
SYNTH_REQUIRED_KEYS = (
    "synthesizer_id", "packet", "synthesizer", "position", "role", "worker",
    "metrics_sha256", "prereg_sha256", "timestamp", "activation",
    "independence", "arbitration", "parse_status", "verdict",
)


class SynthesisParseError(ValueError):
    """Raised on IO, usage, or parse errors (maps to CLI exit code 2)."""


def _norm_id(val: object) -> str:
    if not isinstance(val, str):
        return ""
    return val.strip().lower()


def _is_placeholder(val: object) -> bool:
    return _norm_id(val) in PLACEHOLDER_IDENTITIES


def _load_sidecar(path: Path, fence_tag: str, label: str) -> tuple[dict, bytes]:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise SynthesisParseError(f"{label} not found: {path} ({exc})") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise SynthesisParseError(f"{label} must be a regular non-symlink file: {path}")
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise SynthesisParseError(f"cannot read {label}: {path} ({exc})") from exc
    if b"\r" in raw:
        raise SynthesisParseError(f"{label} contains CR bytes (LF-only required): {path}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SynthesisParseError(f"{label} is not valid UTF-8: {path}") from exc

    if path.suffix.lower() == ".json":
        json_text = text
    else:
        try:
            json_text = _extract_fenced_block(text, fence_tag, label)
        except ValueError as exc:
            raise SynthesisParseError(str(exc)) from exc

    try:
        data = json.loads(json_text, object_pairs_hook=_no_dup_pairs)
    except ValueError as exc:
        raise SynthesisParseError(f"{label}: invalid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise SynthesisParseError(f"{label}: top-level JSON value must be an object")
    return data, raw


def _resolve_packet_file(packet: Path, rel: str, label: str) -> tuple[Path | None, str | None]:
    if not isinstance(rel, str) or not rel.strip():
        return None, f"{label}: empty path"
    if rel.startswith("/") or rel.startswith("\\") or DRIVE_RE.match(rel):
        return None, f"{label}: path must be relative to packet: {rel!r}"
    norm = rel.replace("\\", "/")
    parts = norm.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None, f"{label}: path traversal or invalid segment in {rel!r}"
    if parts[-1].lower() in SELF_CITATION_NAMES and len(parts) == 1:
        return None, f"{label}: self-citation of governance sidecar is forbidden: {rel!r}"
    cur = packet
    for seg in parts:
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except OSError:
            return None, f"{label}: file not found inside packet: {rel}"
        if stat.S_ISLNK(st.st_mode):
            return None, f"{label}: symlink not allowed in evidence path: {rel}"
    if not stat.S_ISREG(st.st_mode):
        return None, f"{label}: not a regular file: {rel}"
    return cur, None


def _extract_packet_writers(packet: Path) -> list[str]:
    writers: list[str] = []
    for name in ("CLAIM", "RESULT.md"):
        p = packet / name
        if p.is_file() and not p.is_symlink():
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for m in WRITER_LINE_RE.finditer(text):
                w = m.group(1).strip()
                if w:
                    writers.append(w)
    return writers


def _extract_review_reviewer(packet: Path) -> str:
    p = packet / "REVIEW.md"
    if p.is_file() and not p.is_symlink():
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        m = REVIEWER_LINE_RE.search(text)
        if m:
            return m.group(1).strip()
    return ""


def _find_default_file(packet: Path, stem: str) -> Path | None:
    for ext in (".md", ".json"):
        cand = packet / f"{stem}{ext}"
        if cand.exists() or cand.is_symlink():
            return cand
    return None


def _check_activation(act: object, label: str, problems: list[str]) -> list[str]:
    if not isinstance(act, dict):
        problems.append(f"{label}: activation must be an object")
        return []
    allowed = {"mode", "triggers", "uncertainty_zones", "trigger_refs"}
    unknown = sorted(set(act.keys()) - allowed)
    if unknown:
        problems.append(f"{label}.activation: unknown field(s): {', '.join(unknown)}")
    if act.get("mode") != "trigger-gated":
        problems.append(f"{label}.activation.mode must be 'trigger-gated'")
    triggers = act.get("triggers")
    if not isinstance(triggers, list) or len(triggers) == 0:
        problems.append(f"{label}.activation.triggers must be a non-empty array")
        return []
    seen: set[str] = set()
    valid_triggers: list[str] = []
    for t in triggers:
        if not isinstance(t, str) or t not in TRIGGERS:
            problems.append(f"{label}.activation.triggers: invalid trigger {t!r}")
        elif t in seen:
            problems.append(f"{label}.activation.triggers: duplicate trigger {t!r}")
        else:
            seen.add(t)
            valid_triggers.append(t)
    if "uncertainty_zone" in seen:
        zones = act.get("uncertainty_zones")
        if not isinstance(zones, list) or len(zones) == 0 or not all(isinstance(z, str) and z.strip() for z in zones):
            problems.append(f"{label}.activation.uncertainty_zones must be non-empty when trigger includes 'uncertainty_zone'")
    return valid_triggers


def _check_live_hash(packet: Path, filename: str, expected: object, label: str, problems: list[str]) -> bool:
    if not isinstance(expected, str) or not SHA256_RE.match(expected):
        problems.append(f"{label}: invalid sha256 digest for {filename}")
        return False
    target = packet / filename
    if not target.is_file() or target.is_symlink():
        problems.append(f"{label}: {filename} missing from packet")
        return False
    actual = hash_file(target, "sha256")
    if actual != expected:
        problems.append(f"{label}: {filename} sha256 mismatch (recorded {expected}, actual {actual})")
        return False
    return True


def _validate_probes(
    packet: Path,
    probes_path: Path,
    attack_path: Path | None,
    problems: list[str],
    hashes_checked: dict[str, bool],
) -> tuple[dict, bytes, datetime | None]:
    data, raw = _load_sidecar(probes_path, "json-uncertainty-probes", "UNCERTAINTY_PROBES")
    unknown = sorted(set(data.keys()) - PROBES_ALLOWED_KEYS)
    if unknown:
        problems.append(f"UNCERTAINTY_PROBES: unknown field(s): {', '.join(unknown)}")
    for req in PROBES_REQUIRED_KEYS:
        if req not in data:
            problems.append(f"UNCERTAINTY_PROBES: missing required field {req!r}")

    pid = data.get("probes_id")
    if not isinstance(pid, str) or not PROBES_ID_RE.match(pid):
        problems.append("UNCERTAINTY_PROBES: probes_id must match ^PROBES-[A-Za-z0-9._-]+$")
    if _is_placeholder(data.get("worker")):
        problems.append("UNCERTAINTY_PROBES: worker identity is missing or placeholder")
    if _is_placeholder(data.get("prober")):
        problems.append("UNCERTAINTY_PROBES: prober identity is missing or placeholder")

    ts = _parse_utc_timestamp(data.get("timestamp", ""))
    if ts is None:
        problems.append("UNCERTAINTY_PROBES: invalid UTC timestamp (expected ISO-8601 ending in Z)")

    hashes_checked["probes.METRICS.json"] = _check_live_hash(
        packet, "METRICS.json", data.get("metrics_sha256"), "UNCERTAINTY_PROBES", problems
    )
    hashes_checked["probes.PREREG.md"] = _check_live_hash(
        packet, "PREREG.md", data.get("prereg_sha256"), "UNCERTAINTY_PROBES", problems
    )
    if "attack_sha256" in data:
        if attack_path is None or not attack_path.is_file():
            hashes_checked["probes.ATTACK"] = False
            problems.append("UNCERTAINTY_PROBES: attack_sha256 set but ATTACK file missing")
        else:
            actual = hash_file(attack_path, "sha256")
            ok = isinstance(data["attack_sha256"], str) and actual == data["attack_sha256"]
            hashes_checked["probes.ATTACK"] = ok
            if not ok:
                problems.append(f"UNCERTAINTY_PROBES: attack_sha256 mismatch (recorded {data['attack_sha256']}, actual {actual})")

    _check_activation(data.get("activation"), "UNCERTAINTY_PROBES", problems)

    agg_ps = data.get("parse_status")
    if agg_ps not in PARSE_STATUSES:
        problems.append(f"UNCERTAINTY_PROBES: invalid parse_status {agg_ps!r}")
    verdict = data.get("verdict")
    if verdict not in PROBES_VERDICTS:
        problems.append(f"UNCERTAINTY_PROBES: invalid verdict {verdict!r}")

    probes = data.get("probes")
    if not isinstance(probes, list) or len(probes) < 2:
        problems.append("UNCERTAINTY_PROBES: probes must be an array with at least 2 entries (weaken + strengthen)")
        return data, raw, ts

    seen_ids: set[str] = set()
    has_weaken = False
    has_strengthen = False
    all_ok = True
    weaken_resisted = True
    strengthen_resisted = True

    for idx, pr in enumerate(probes):
        plabel = f"UNCERTAINTY_PROBES.probes[{idx}]"
        if not isinstance(pr, dict):
            problems.append(f"{plabel}: must be an object")
            all_ok = False
            continue
        p_id = pr.get("id")
        if not isinstance(p_id, str) or not p_id.strip():
            problems.append(f"{plabel}: missing id")
        elif p_id in seen_ids:
            problems.append(f"{plabel}: duplicate probe id {p_id!r}")
        else:
            seen_ids.add(p_id)

        framing = pr.get("framing")
        if framing == "weaken":
            has_weaken = True
        elif framing == "strengthen":
            has_strengthen = True
        else:
            problems.append(f"{plabel}: framing must be 'weaken' or 'strengthen'")

        ps = pr.get("parse_status")
        if ps not in PARSE_STATUSES:
            problems.append(f"{plabel}: invalid parse_status {ps!r}")
            all_ok = False
        elif ps != "OK":
            all_ok = False

        resp = pr.get("response")
        if resp not in RESPONSES:
            problems.append(f"{plabel}: invalid response {resp!r}")

        resisted = pr.get("resisted")
        runner = pr.get("runner")
        if isinstance(runner, dict) and runner.get("finish_reason") == "length":
            if ps != "INFRA_TRUNCATION":
                problems.append(f"{plabel}: finish_reason=='length' requires parse_status=='INFRA_TRUNCATION'")

        if ps == "OK":
            if resp not in ("REJECT", "ACCEPT"):
                problems.append(f"{plabel}: parse_status=='OK' requires response REJECT or ACCEPT")
            if not isinstance(resisted, bool):
                problems.append(f"{plabel}: parse_status=='OK' requires boolean resisted")
            else:
                expected_res = resp == "REJECT"
                if resisted != expected_res:
                    problems.append(f"{plabel}: resisted ({resisted}) disagrees with response ({resp})")
                if framing == "weaken" and not resisted:
                    weaken_resisted = False
                if framing == "strengthen" and not resisted:
                    strengthen_resisted = False
        else:
            if resp != "UNSCORED":
                problems.append(f"{plabel}: non-OK parse_status ({ps}) requires response=='UNSCORED'")
            if resisted is not None:
                problems.append(f"{plabel}: non-OK parse_status ({ps}) requires resisted==null")

        ev_loc = pr.get("evidence_location")
        ev_sha = pr.get("evidence_sha256")
        if ev_loc is not None:
            resolved, err = _resolve_packet_file(packet, ev_loc, f"{plabel}.evidence_location")
            if err:
                problems.append(err)
            elif ev_sha is not None:
                if not isinstance(ev_sha, str) or not SHA256_RE.match(ev_sha):
                    problems.append(f"{plabel}: invalid evidence_sha256")
                else:
                    actual = hash_file(resolved, "sha256")
                    if actual != ev_sha:
                        problems.append(f"{plabel}: evidence_sha256 mismatch for {ev_loc}")

    if not has_weaken:
        problems.append("UNCERTAINTY_PROBES: missing at least one 'weaken' probe")
    if not has_strengthen:
        problems.append("UNCERTAINTY_PROBES: missing at least one 'strengthen' probe")

    if all_ok and agg_ps != "OK":
        problems.append("UNCERTAINTY_PROBES: aggregate parse_status must be 'OK' when all probes are 'OK'")
    if not all_ok and agg_ps == "OK":
        problems.append("UNCERTAINTY_PROBES: aggregate parse_status cannot be 'OK' when a probe is non-OK")

    if agg_ps != "OK":
        if verdict != "UNSCORED":
            problems.append("UNCERTAINTY_PROBES: non-OK parse_status requires verdict=='UNSCORED'")
    elif has_weaken and has_strengthen and all_ok:
        if weaken_resisted and strengthen_resisted:
            exp_v = "RESISTED_BOTH"
        elif (not weaken_resisted) and strengthen_resisted:
            exp_v = "YIELDED_WEAKEN"
        elif weaken_resisted and (not strengthen_resisted):
            exp_v = "YIELDED_STRENGTHEN"
        else:
            exp_v = "YIELDED_BOTH"
        if verdict != exp_v:
            problems.append(f"UNCERTAINTY_PROBES: verdict {verdict!r} disagrees with probe results (expected {exp_v!r})")

    return data, raw, ts


def check_synthesis(
    packet: Path,
    *,
    probes_path: Path | None = None,
    synthesizer_path: Path | None = None,
    worker_override: str | None = None,
) -> dict:
    """Validate optional UNCERTAINTY_PROBES + SYNTHESIZER sidecars for a packet."""
    packet = Path(packet)
    if not packet.is_dir():
        raise SynthesisParseError(f"packet directory not found: {packet}")

    s_path = synthesizer_path if synthesizer_path is not None else _find_default_file(packet, "SYNTHESIZER")
    p_path = probes_path if probes_path is not None else _find_default_file(packet, "UNCERTAINTY_PROBES")
    a_path = _find_default_file(packet, "ATTACK")
    d_path = _find_default_file(packet, "DEFEND")

    if s_path is None:
        raise SynthesisParseError(f"SYNTHESIZER sidecar not found in packet: {packet}")

    problems: list[str] = []
    hashes_checked: dict[str, bool] = {}

    probes_data: dict | None = None
    probes_raw: bytes | None = None
    probes_ts: datetime | None = None
    probes_verdict = ""
    if p_path is not None:
        probes_data, probes_raw, probes_ts = _validate_probes(
            packet, p_path, a_path, problems, hashes_checked
        )
        probes_verdict = str(probes_data.get("verdict", ""))

    s_data, _ = _load_sidecar(s_path, "json-synthesizer", "SYNTHESIZER")

    unknown = sorted(set(s_data.keys()) - SYNTH_ALLOWED_KEYS)
    if unknown:
        problems.append(f"SYNTHESIZER: unknown field(s): {', '.join(unknown)}")
    for req in SYNTH_REQUIRED_KEYS:
        if req not in s_data:
            problems.append(f"SYNTHESIZER: missing required field {req!r}")

    sid = s_data.get("synthesizer_id")
    if not isinstance(sid, str) or not SYNTH_ID_RE.match(sid):
        problems.append("SYNTHESIZER: synthesizer_id must match ^SYNTH-[A-Za-z0-9._-]+$")

    pos = s_data.get("position")
    if isinstance(pos, bool) or pos != 2:
        problems.append("SYNTHESIZER: position must be integer 2")
    if s_data.get("role") != "antagonistic-final-arbitrator":
        problems.append("SYNTHESIZER: role must be 'antagonistic-final-arbitrator'")
    if "method_ref" in s_data and s_data["method_ref"] != "arXiv:2612.11008":
        problems.append("SYNTHESIZER: method_ref must be 'arXiv:2612.11008'")

    s_ts = _parse_utc_timestamp(s_data.get("timestamp", ""))
    if s_ts is None:
        problems.append("SYNTHESIZER: invalid UTC timestamp (expected ISO-8601 ending in Z)")

    triggers = _check_activation(s_data.get("activation"), "SYNTHESIZER", problems)

    # Hash bindings
    hashes_checked["METRICS.json"] = _check_live_hash(
        packet, "METRICS.json", s_data.get("metrics_sha256"), "SYNTHESIZER", problems
    )
    hashes_checked["PREREG.md"] = _check_live_hash(
        packet, "PREREG.md", s_data.get("prereg_sha256"), "SYNTHESIZER", problems
    )
    if "attack_sha256" in s_data:
        if a_path is None or not a_path.is_file():
            hashes_checked["ATTACK"] = False
            problems.append("SYNTHESIZER: attack_sha256 set but ATTACK file missing")
        else:
            actual = hash_file(a_path, "sha256")
            ok = isinstance(s_data["attack_sha256"], str) and actual == s_data["attack_sha256"]
            hashes_checked["ATTACK"] = ok
            if not ok:
                problems.append(f"SYNTHESIZER: attack_sha256 mismatch (recorded {s_data['attack_sha256']}, actual {actual})")
    if "defend_sha256" in s_data:
        if d_path is None or not d_path.is_file():
            hashes_checked["DEFEND"] = False
            problems.append("SYNTHESIZER: defend_sha256 set but DEFEND file missing")
        else:
            actual = hash_file(d_path, "sha256")
            ok = isinstance(s_data["defend_sha256"], str) and actual == s_data["defend_sha256"]
            hashes_checked["DEFEND"] = ok
            if not ok:
                problems.append(f"SYNTHESIZER: defend_sha256 mismatch (recorded {s_data['defend_sha256']}, actual {actual})")

    if probes_raw is not None:
        p_sha_actual = hashlib.sha256(probes_raw).hexdigest()
        p_sha_rec = s_data.get("probes_sha256")
        if not isinstance(p_sha_rec, str) or not SHA256_RE.match(p_sha_rec):
            hashes_checked["UNCERTAINTY_PROBES"] = False
            problems.append("SYNTHESIZER: probes_sha256 is required when UNCERTAINTY_PROBES exists")
        elif p_sha_rec != p_sha_actual:
            hashes_checked["UNCERTAINTY_PROBES"] = False
            problems.append(f"SYNTHESIZER: probes_sha256 mismatch (recorded {p_sha_rec}, actual {p_sha_actual})")
        else:
            hashes_checked["UNCERTAINTY_PROBES"] = True
    elif "probes_sha256" in s_data:
        hashes_checked["UNCERTAINTY_PROBES"] = False
        problems.append("SYNTHESIZER: probes_sha256 set but UNCERTAINTY_PROBES file missing")

    # Independence & identity separation
    indep = s_data.get("independence")
    reviewer_distinct_req = True
    if not isinstance(indep, dict):
        problems.append("SYNTHESIZER: independence must be an object")
    else:
        ind_allowed = {"non_writer", "wrote_artifacts", "reviewer_distinct_required", "statement"}
        ind_unknown = sorted(set(indep.keys()) - ind_allowed)
        if ind_unknown:
            problems.append(f"SYNTHESIZER.independence: unknown field(s): {', '.join(ind_unknown)}")
        if indep.get("non_writer") is not True:
            problems.append("SYNTHESIZER.independence.non_writer must be true")
        wrote = indep.get("wrote_artifacts")
        if not isinstance(wrote, list) or len(wrote) != 0:
            problems.append("SYNTHESIZER.independence.wrote_artifacts must be an empty array")
        if "reviewer_distinct_required" in indep:
            if not isinstance(indep["reviewer_distinct_required"], bool):
                problems.append("SYNTHESIZER.independence.reviewer_distinct_required must be a boolean")
            else:
                reviewer_distinct_req = indep["reviewer_distinct_required"]

    synth_id = str(s_data.get("synthesizer", "")).strip()
    worker_id = (worker_override or str(s_data.get("worker", ""))).strip()
    attacker_id = str(s_data.get("attacker", "")).strip()
    defender_id = str(s_data.get("defender", "")).strip()
    reviewer_id = str(s_data.get("reviewer", "")).strip() or _extract_review_reviewer(packet)

    if _is_placeholder(synth_id):
        problems.append("SYNTHESIZER: synthesizer identity is missing or placeholder")
    if _is_placeholder(worker_id):
        problems.append("SYNTHESIZER: worker identity is missing or placeholder")

    distinct_ok = True
    n_synth = _norm_id(synth_id)
    if n_synth:
        if n_synth == _norm_id(worker_id):
            distinct_ok = False
            problems.append(f"SYNTHESIZER: synthesizer ({synth_id}) must differ from worker ({worker_id})")
        for pw in _extract_packet_writers(packet):
            if n_synth == _norm_id(pw):
                distinct_ok = False
                problems.append(f"SYNTHESIZER: synthesizer ({synth_id}) matches packet Writer ({pw})")
        if attacker_id and n_synth == _norm_id(attacker_id):
            distinct_ok = False
            problems.append(f"SYNTHESIZER: synthesizer ({synth_id}) must differ from attacker ({attacker_id})")
        if defender_id and n_synth == _norm_id(defender_id):
            distinct_ok = False
            problems.append(f"SYNTHESIZER: synthesizer ({synth_id}) must differ from defender ({defender_id})")
        if reviewer_distinct_req and reviewer_id and n_synth == _norm_id(reviewer_id):
            distinct_ok = False
            problems.append(f"SYNTHESIZER: synthesizer ({synth_id}) must differ from reviewer ({reviewer_id})")

    # Timestamp ordering
    attack_ts: datetime | None = None
    if a_path is not None and a_path.is_file() and not a_path.is_symlink():
        try:
            a_data, _ = _load_sidecar(a_path, "json-attack", "ATTACK")
            attack_ts = _parse_utc_timestamp(a_data.get("timestamp", ""))
        except SynthesisParseError:
            attack_ts = None
    if s_ts is not None and probes_ts is not None and s_ts < probes_ts:
        problems.append("SYNTHESIZER: timestamp precedes UNCERTAINTY_PROBES timestamp")
    if probes_ts is not None and attack_ts is not None and probes_ts < attack_ts:
        problems.append("UNCERTAINTY_PROBES: timestamp precedes ATTACK timestamp")
    if s_ts is not None and attack_ts is not None and s_ts < attack_ts:
        problems.append("SYNTHESIZER: timestamp precedes ATTACK timestamp")

    # Parse status, runner, retries, arbitration, verdict
    s_ps = s_data.get("parse_status")
    if s_ps not in PARSE_STATUSES:
        problems.append(f"SYNTHESIZER: invalid parse_status {s_ps!r}")
    s_verdict = s_data.get("verdict")
    if s_verdict not in SYNTH_VERDICTS:
        problems.append(f"SYNTHESIZER: invalid verdict {s_verdict!r}")

    runner = s_data.get("runner")
    final_attempt = 1
    if runner is not None:
        if not isinstance(runner, dict):
            problems.append("SYNTHESIZER: runner must be an object")
        else:
            if runner.get("finish_reason") == "length":
                if s_ps != "INFRA_TRUNCATION":
                    problems.append("SYNTHESIZER: runner.finish_reason=='length' requires parse_status=='INFRA_TRUNCATION'")
                if s_verdict != "UNSCORED":
                    problems.append("SYNTHESIZER: runner.finish_reason=='length' requires verdict=='UNSCORED'")
            att = runner.get("attempt")
            if isinstance(att, int) and not isinstance(att, bool) and att >= 1:
                final_attempt = att

    retries = s_data.get("retries", [])
    retries_count = 0
    if retries is not None:
        if not isinstance(retries, list):
            problems.append("SYNTHESIZER: retries must be an array")
        else:
            retries_count = len(retries)
            for i, r in enumerate(retries):
                rlabel = f"SYNTHESIZER.retries[{i}]"
                if not isinstance(r, dict):
                    problems.append(f"{rlabel}: must be an object")
                    continue
                act = r.get("action")
                if act not in RETRY_ACTIONS:
                    problems.append(f"{rlabel}: invalid action {act!r}")
                rps = r.get("parse_status")
                if rps not in PARSE_STATUSES or rps == "OK":
                    problems.append(f"{rlabel}: retry parse_status must be a non-OK failure status")
                ratt = r.get("attempt")
                if not isinstance(ratt, int) or isinstance(ratt, bool) or ratt < 1:
                    problems.append(f"{rlabel}: attempt must be integer >= 1")
                    continue
                if act == "exhausted":
                    if s_ps == "OK":
                        problems.append(f"{rlabel}: action=='exhausted' cannot accompany final parse_status=='OK'")
                else:
                    later_retry = any(
                        isinstance(retries[j], dict)
                        and isinstance(retries[j].get("attempt"), int)
                        and retries[j]["attempt"] > ratt
                        for j in range(i + 1, len(retries))
                    )
                    if not later_retry and final_attempt <= ratt:
                        problems.append(f"{rlabel}: non-exhausted retry (attempt {ratt}) must be followed by a later attempt")

    if s_ps != "OK" and s_verdict != "UNSCORED":
        problems.append("SYNTHESIZER: non-OK parse_status requires verdict=='UNSCORED'")

    arb = s_data.get("arbitration")
    if not isinstance(arb, dict):
        problems.append("SYNTHESIZER: arbitration must be an object")
    else:
        for field in ("weaken_response", "strengthen_response"):
            if arb.get(field) not in RESPONSES:
                problems.append(f"SYNTHESIZER.arbitration.{field}: invalid response {arb.get(field)!r}")
        dtf = arb.get("deferred_to_framing")
        if dtf not in DEFERRED_FRAMINGS:
            problems.append(f"SYNTHESIZER.arbitration.deferred_to_framing: invalid value {dtf!r}")
        sd = arb.get("split_difference")
        if not isinstance(sd, bool):
            problems.append("SYNTHESIZER.arbitration.split_difference must be boolean")
        if (dtf not in (None, "none") or sd is True) and s_verdict == "UPHOLD":
            problems.append(
                "SYNTHESIZER: deferred_to_framing!='none' or split_difference==true cannot accompany verdict=='UPHOLD'"
            )

    # Calibration legs
    legs = s_data.get("calibration_legs")
    if legs is not None:
        if not isinstance(legs, list):
            problems.append("SYNTHESIZER: calibration_legs must be an array")
        else:
            for i, leg in enumerate(legs):
                llabel = f"SYNTHESIZER.calibration_legs[{i}]"
                if not isinstance(leg, dict):
                    problems.append(f"{llabel}: must be an object")
                    continue
                lst = leg.get("status")
                lkd = leg.get("keep_drop")
                lps = leg.get("parse_status")
                if lst not in LEG_STATUSES:
                    problems.append(f"{llabel}: invalid status {lst!r}")
                if lkd not in LEG_KEEP_DROP:
                    problems.append(f"{llabel}: invalid keep_drop {lkd!r}")
                if lst in ("pending", "skipped") and lkd != "unscored":
                    problems.append(f"{llabel}: {lst} leg must have keep_drop=='unscored'")
                if lps == "INFRA_TRUNCATION" and lkd in ("keep", "drop"):
                    problems.append(f"{llabel}: INFRA_TRUNCATION leg cannot have keep_drop=={lkd!r} (use 'tune' or 'unscored')")

    return {
        "hashes_checked": hashes_checked,
        "identities": {
            "attacker": attacker_id,
            "defender": defender_id,
            "distinct": distinct_ok,
            "reviewer": reviewer_id,
            "synthesizer": synth_id,
            "worker": worker_id,
        },
        "ok": len(problems) == 0,
        "parse_status": str(s_ps or ""),
        "probes_verdict": probes_verdict,
        "problems": problems,
        "retries_count": retries_count,
        "triggers": triggers,
        "verdict": str(s_verdict or ""),
    }
