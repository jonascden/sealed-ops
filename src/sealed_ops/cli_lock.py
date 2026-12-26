"""Single-host cross-platform mutex wrapper for external model CLI commands."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from sealed_ops.filelock import LockTimeoutError, file_lock

API_KEY_VARS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "XAI_API_KEY",
    "GROK_API_KEY",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
)

EXIT_USAGE_CAP = 75
EXIT_COOLDOWN = 76
EXIT_LOAD = 77
EXIT_LOCK_TIMEOUT = 78

PROVIDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _load1() -> float | None:
    try:
        return round(os.getloadavg()[0], 3)
    except (OSError, AttributeError):
        return None


def _append_log(log_path: Path, record: dict) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_lock = log_path.with_name(log_path.name + ".lock")
    with file_lock(log_lock):
        fd = os.open(log_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o644)
        try:
            os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)


def _read_state(path: Path) -> dict:
    if not path.exists():
        return {"providers": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"providers": {}}
    data.setdefault("providers", {})
    return data


def _write_state(path: Path, state: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def run_locked(
    command: list[str],
    provider: str = "default",
    lock_dir: Path | None = None,
    log_path: Path | None = None,
    cooldown_min: float = 0.0,
    usage_pct: float | None = None,
    max_usage_pct: float = 80.0,
    max_load: float | None = None,
    strip_api_keys: bool = False,
    lock_timeout: float | None = None,
    env: dict | None = None,
) -> dict:
    if not command:
        raise ValueError("no command given")
    if not PROVIDER_RE.match(provider):
        raise ValueError(f"invalid provider name: {provider!r}")
    lock_dir = Path(lock_dir) if lock_dir else Path.cwd() / ".sealed-ops-locks"
    lock_dir.mkdir(parents=True, exist_ok=True)
    log_path = Path(log_path) if log_path else lock_dir / "cli-lock-runs.jsonl"
    state_path = lock_dir / "cooldown-state.json"
    state_lock = lock_dir / "cooldown-state.lock"

    load_before = _load1()
    warnings: list[str] = []
    if max_load is not None and load_before is None:
        msg = "WARNING: --max-load was specified, but 1-minute load average is unavailable on this platform; load gate skipped"
        warnings.append(msg)
        print(msg, file=sys.stderr)

    record: dict = {
        "provider": provider,
        "pid": os.getpid(),
        "command": list(command),
        "requested_at": _iso(time.time()),
        "load1_before": load_before,
        "cooldown_min": cooldown_min,
        "usage_pct": usage_pct,
        "max_usage_pct": max_usage_pct,
        "max_load": max_load,
        "stripped_env": [],
        "warnings": warnings,
    }

    def refuse(reason: str, code: int) -> dict:
        record.update(status="REFUSED", reason=reason, exit_code=code, finished_at=_iso(time.time()))
        _append_log(log_path, record)
        return record

    if usage_pct is not None and usage_pct >= max_usage_pct:
        return refuse(f"usage {usage_pct}% >= cap {max_usage_pct}%", EXIT_USAGE_CAP)
    if max_load is not None and load_before is not None and load_before > max_load:
        return refuse(f"host load1 {load_before} > max {max_load}", EXIT_LOAD)

    lock_path = lock_dir / f"{provider}.lock"
    wait_start = time.time()
    try:
        with file_lock(lock_path, timeout=lock_timeout):
            acquired = time.time()
            record["acquired_at"] = _iso(acquired)
            record["wait_seconds"] = round(acquired - wait_start, 3)

            if cooldown_min > 0:
                with file_lock(state_lock):
                    state = _read_state(state_path)
                last = state["providers"].get(provider, {}).get("last_call_epoch")
                if last is not None:
                    elapsed_min = (time.time() - float(last)) / 60.0
                    record["cooldown_elapsed_min"] = round(elapsed_min, 3)
                    if elapsed_min < cooldown_min:
                        record["cooldown_remaining_min"] = round(cooldown_min - elapsed_min, 3)
                        return refuse(
                            f"cooldown active for {provider}: {cooldown_min - elapsed_min:.2f} min remaining",
                            EXIT_COOLDOWN,
                        )

            child_env = dict(os.environ if env is None else env)
            if strip_api_keys:
                record["stripped_env"] = sorted(k for k in API_KEY_VARS if k in child_env)
                for k in API_KEY_VARS:
                    child_env.pop(k, None)

            started = time.time()
            record["started_at"] = _iso(started)
            try:
                proc = subprocess.run(command, env=child_env)
                code = proc.returncode
            except FileNotFoundError:
                code = 127
            except PermissionError:
                code = 126
            released = time.time()

            with file_lock(state_lock):
                state = _read_state(state_path)
                state["providers"][provider] = {
                    "last_call_epoch": released,
                    "last_call_utc": _iso(released),
                    "last_exit_code": code,
                }
                _write_state(state_path, state)

            record.update(
                status="RAN",
                released_at=_iso(released),
                hold_seconds=round(released - acquired, 3),
                load1_after=_load1(),
                exit_code=code,
                state_file=str(state_path),
            )
            _append_log(log_path, record)
            return record
    except LockTimeoutError:
        record["wait_seconds"] = round(time.time() - wait_start, 3)
        return refuse("lock timeout", EXIT_LOCK_TIMEOUT)
