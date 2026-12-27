"""Command-line interface for sealed-ops."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from sealed_ops import __version__
from sealed_ops import attest, cli_lock, defend, ledger, packet, review_gate


def _print_verify(report: dict) -> None:
    print(f"packet: {report['packet']}")
    print(f"algo: {report['algo']} ({report['manifest']})")
    print(f"checksums: {report['checksums']}")
    print(f"unlisted files: {len(report['unlisted'])}")
    print(f"missing files: {len(report['missing'])}")
    print(f"stray artifacts: {len(report['stray'])}")
    print(f"CR bytes: {report['cr_bytes']}")
    if report.get("review_binding"):
        rb = report["review_binding"]
        print(f"review verdict: {rb.get('actual_verdict')} (required: {rb.get('expected_verdict')})")
    if report.get("attestation"):
        att = report["attestation"]
        print(
            f"attestation: signer={att['signer']} sig={'OK' if att['signature_ok'] else 'FAIL'} "
            f"subjects={att['subjects_verified']}"
        )
    if report.get("defend_binding"):
        db = report["defend_binding"]
        print(f"defend verdict: {db.get('verdict')} (ok: {db.get('ok')})")
    for p in report["pinned_inputs"]:
        print(f"pinned input {p['status']}: {p['path']}")
    for prob in report["problems"]:
        print(f"PROBLEM: {prob}")
    print("VERIFY: " + ("PASS" if report["ok"] else "FAIL"))


def _print_defend(report: dict) -> None:
    ids = report["identities"]
    print(f"verdict: {report['verdict']}")
    print(
        f"identities: worker={ids['worker']} attacker={ids['attacker']} "
        f"defender={ids['defender']} (distinct: {ids['distinct']})"
    )
    f = report["findings"]
    print(f"findings: total={f['total']} blocking={f['blocking']} dispositioned={f['dispositioned']}")
    for prob in report["problems"]:
        print(f"PROBLEM: {prob}")
    print("DEFEND-CHECK: " + ("PASS" if report["ok"] else "FAIL"))

def _print_ledger_verify(report: dict) -> None:
    print(f"ledger: {report['ledger']}")
    print(f"rows: {report['rows']}")
    if report.get("head_sha256"):
        print(f"head sha256: {report['head_sha256']}")
    if report.get("ledger_sha256"):
        print(f"ledger sha256: {report['ledger_sha256']}")
    for prob in report["problems"]:
        print(f"PROBLEM: {prob}")
    print("LEDGER VERIFY: " + ("PASS" if report["ok"] else "FAIL"))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sealed-ops",
        description="Deterministic, human-gated multi-agent operations primitives.",
    )
    p.add_argument("--version", action="version", version=f"sealed-ops {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    ini = sub.add_parser("init", help="scaffold a new packet from clean templates")
    ini.add_argument("packet")
    ini.add_argument("--job-id", help="job identifier (default: directory name)")
    ini.add_argument("--writer", default="worker-role")
    ini.add_argument("--reviewer", default="independent-auditor")
    ini.add_argument("--force", action="store_true", help="overwrite existing template files")
    ini.add_argument("--json", action="store_true", help="print result as JSON")

    pr = sub.add_parser("prereg", help="hash PREREG.md (and optional gates.json) and log a PREREG commitment row")
    pr.add_argument("prereg", help="path to PREREG.md")
    pr.add_argument("--ledger", required=True, help="path to LANE-LEDGER.md")
    pr.add_argument("--job-id", required=True)
    pr.add_argument("--owner", required=True)
    pr.add_argument("--gates", help="optional path to gates.json")
    pr.add_argument("--notes", default="-")
    pr.add_argument("--timestamp", help="UTC ISO-8601 ending in Z (default: now)")
    pr.add_argument("--json", action="store_true", help="print result as JSON")

    s = sub.add_parser("seal", help="write an LF-only SHA256SUMS manifest for a packet")
    s.add_argument("packet")
    s.add_argument("--algo", choices=("sha256", "md5"), default="sha256",
                   help="manifest hash algorithm (default: sha256; md5 is deprecated/legacy-only)")
    s.add_argument("--normalize-lf", action="store_true", help="convert CRLF/CR to LF in text files before sealing")
    s.add_argument("--force", action="store_true", help="rewrite manifest of an unsealed draft only")
    s.add_argument("--json", action="store_true", help="print result as JSON")

    v = sub.add_parser("verify", help="strictly read-only packet verification")
    v.add_argument("packet")
    v.add_argument("--algo", choices=("sha256", "md5"), default="sha256",
                   help="manifest hash algorithm (default: sha256; md5 is deprecated/legacy-only)")
    v.add_argument("--require-review-only", action="store_true")
    v.add_argument("--require-verdict", help="require REVIEW.md VERDICT (e.g. PASS) and verify recorded file hashes")
    v.add_argument("--require-signer", help="require valid OpenSSH signature on in-toto attestation from this identity")
    v.add_argument("--allowed-signers", help="path to OpenSSH allowed_signers file (required with --require-signer)")
    v.add_argument("--attestation", help="path to ATTESTATION.json (default: <packet>/ATTESTATION.json)")
    v.add_argument("--pinned-inputs", help="JSON string or path to pinned-input hashes")
    v.add_argument("--require-defend", action="store_true", help="require passing defend-check on packet")
    v.add_argument("--max-ext", action="append", default=[], metavar=".EXT=N")
    v.add_argument("--json", action="store_true", help="print the full report as JSON")


    dc = sub.add_parser("defend-check", help="verify Attack/Defend hash bindings, identities, dispositions, and evidence")
    dc.add_argument("packet")
    dc.add_argument("--attack", help="path to ATTACK.md or ATTACK.json (default: <packet>/ATTACK.md)")
    dc.add_argument("--defend", help="path to DEFEND.md or DEFEND.json (default: <packet>/DEFEND.md)")
    dc.add_argument("--worker", help="optional worker identity override")
    dc.add_argument("--fail-on", choices=("critical", "high", "medium", "low"), default="high",
                    help="minimum severity requiring disposition (default: high)")
    dc.add_argument("--strict", action="store_true", help="alias for --fail-on low (require all severities)")
    dc.add_argument("--allow-critical-accepted-risk", action="store_true",
                    help="allow accepted-risk on critical findings when residual_risk and approval are present")
    dc.add_argument("--json", action="store_true", help="print the full report as JSON")

    at = sub.add_parser("attest", help="generate an in-toto Statement v1 attestation (optionally SSH-signed)")
    at.add_argument("packet")
    at.add_argument("--out", help="output path (default: <packet>/ATTESTATION.json)")
    at.add_argument("--writer", help="writer role (default: parsed from REVIEW.md)")
    at.add_argument("--reviewer", help="reviewer role (default: parsed from REVIEW.md)")
    at.add_argument("--verdict", help="review verdict (default: parsed from REVIEW.md)")
    at.add_argument("--ledger-head", help="optional 64-hex ledger head SHA-256 to bind into predicate")
    at.add_argument("--sign-key", help="optional OpenSSH private key path to sign with ssh-keygen -Y sign")
    at.add_argument("--timestamp", help="UTC ISO-8601 ending in Z (default: now)")
    at.add_argument("--json", action="store_true", help="print result as JSON")

    la = sub.add_parser("ledger-append", help="append one hash-chained row to the locked append-only ledger")
    la.add_argument("ledger")
    la.add_argument("--job-id", required=True)
    la.add_argument("--owner", required=True)
    la.add_argument("--status", required=True)
    la.add_argument("--notes", default="-")
    la.add_argument("--timestamp", help="UTC ISO-8601 ending in Z (default: now)")
    la.add_argument("--requires-logged", action="append", default=[], metavar="JOB_ID")
    la.add_argument("--forbid", action="append", default=[], metavar="REGEX")
    la.add_argument("--forbid-ips", action="store_true", help="also forbid public non-version IPv4 addresses")
    la.add_argument("--json", action="store_true", help="print result as JSON")

    lv = sub.add_parser("ledger-verify", help="strictly read-only integrity and hash-chain check of a ledger")
    lv.add_argument("ledger")
    lv.add_argument("--expected-head", help="optional expected 64-hex head ROW_SHA256")
    lv.add_argument("--json", action="store_true", help="print report as JSON")

    ri = sub.add_parser("rulings-index", help="read-only rulings extract and queue audit")
    ri.add_argument("ledger")
    ri.add_argument("--out", help="write RULINGS-INDEX.md here (default: stdout)")
    ri.add_argument("--queue", help="optional queue.json to audit")
    ri.add_argument("--stale-days", type=float, default=7.0)
    ri.add_argument("--fail-on-findings", action="store_true")
    ri.add_argument("--json", action="store_true", help="print structured report as JSON")

    rg = sub.add_parser("review-gate", help="independent, artifact-grounded review")
    rg.add_argument("--metrics", required=True)
    rg.add_argument("--gates", required=True, help="gates JSON or PREREG markdown with json-gates block")
    rg.add_argument("--prereg", help="optional PREREG.md path to record PREREG_SHA256 in REVIEW.md")
    rg.add_argument("--writer", required=True)
    rg.add_argument("--reviewer", required=True)
    rg.add_argument("--writer-verdict")
    rg.add_argument("--reviewer-verdict")
    rg.add_argument("--tiebreaker")
    rg.add_argument("--tiebreaker-verdict")
    rg.add_argument("--result", help="optional RESULT.md prose to scan")
    rg.add_argument("--out", help="write REVIEW.md here")
    rg.add_argument("--force", action="store_true")
    rg.add_argument("--json", action="store_true", help="print structured result as JSON")

    cl = sub.add_parser("cli-lock", help="[optional add-on] run a command under a single-host mutex")
    cl.add_argument("--provider", default="default")
    cl.add_argument("--lock-dir")
    cl.add_argument("--log")
    cl.add_argument("--cooldown-min", type=float, default=0.0)
    cl.add_argument("--usage-pct", type=float)
    cl.add_argument("--max-usage-pct", type=float, default=80.0)
    cl.add_argument("--max-load", type=float)
    cl.add_argument("--strip-api-keys", action="store_true")
    cl.add_argument("--lock-timeout", type=float)
    cl.add_argument("--json", action="store_true", help="print JSON summary")
    cl.add_argument("command", nargs=argparse.REMAINDER)
    return p


def _emit_error(kind: str, message: str, as_json: bool) -> None:
    if as_json:
        print(json.dumps({"ok": False, "error": kind, "message": message}, sort_keys=True))
    else:
        print(f"{kind}: {message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    as_json = bool(getattr(args, "json", False))
    try:
        if args.cmd == "init":
            res = packet.init_packet(
                Path(args.packet),
                job_id=args.job_id,
                writer=args.writer,
                reviewer=args.reviewer,
                force=args.force,
            )
            if as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(f"initialized {res['packet']} ({', '.join(res['created'])})")
            return 0
        if args.cmd == "prereg":
            res = ledger.prereg_commit(
                Path(args.prereg),
                Path(args.ledger),
                job_id=args.job_id,
                owner=args.owner,
                gates_path=Path(args.gates) if args.gates else None,
                notes=args.notes,
                timestamp=args.timestamp,
            )
            if as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(f"prereg committed {res['job_id']} (line {res['line']})")
                print(f"prereg sha256 {res['prereg_sha256']}")
                if res.get("gates_sha256"):
                    print(f"gates sha256 {res['gates_sha256']}")
                print(f"row sha256 {res['row_sha256']}")
            return 0
        if args.cmd == "seal":
            res = packet.seal_packet(
                Path(args.packet),
                algo=args.algo,
                normalize_lf=args.normalize_lf,
                force=args.force,
            )
            if as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(f"sealed {res['files']} files ({res['manifest']}); manifest {res['algo']} {res['manifest_hash']}")
            return 0
        if args.cmd == "verify":
            rep = packet.verify_packet(
                Path(args.packet),
                algo=args.algo,
                require_review_only=args.require_review_only,
                pinned_inputs=args.pinned_inputs,
                max_ext=args.max_ext,
                require_verdict=args.require_verdict,
                require_signer=args.require_signer,
                allowed_signers=Path(args.allowed_signers) if args.allowed_signers else None,
                attestation=Path(args.attestation) if args.attestation else None,
                require_defend=args.require_defend,
            )
            if as_json:
                print(json.dumps(rep, indent=2, sort_keys=True))
            else:
                _print_verify(rep)
            return 0 if rep["ok"] else 1
        if args.cmd == "defend-check":
            rep = defend.check_defend(
                Path(args.packet),
                attack_path=Path(args.attack) if args.attack else None,
                defend_path=Path(args.defend) if args.defend else None,
                worker_override=args.worker,
                fail_on=args.fail_on,
                strict=args.strict,
                allow_critical_accepted_risk=args.allow_critical_accepted_risk,
            )
            if as_json:
                print(json.dumps(rep, indent=2, sort_keys=True))
            else:
                _print_defend(rep)
            return 0 if rep["ok"] else 1

        if args.cmd == "attest":
            res = attest.create_attestation(
                Path(args.packet),
                out=Path(args.out) if args.out else None,
                writer=args.writer,
                reviewer=args.reviewer,
                verdict=args.verdict,
                ledger_head=args.ledger_head,
                sign_key=Path(args.sign_key) if args.sign_key else None,
                timestamp=args.timestamp,
            )
            if as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                sig_note = f" (signed: {res['signature']})" if res["signed"] else " (unsigned)"
                print(f"attested {res['attestation']} ({res['subjects']} subjects){sig_note}")
                print(f"attestation sha256 {res['attestation_sha256']}")
            return 0
        if args.cmd == "ledger-append":
            res = ledger.append_row(
                Path(args.ledger),
                job_id=args.job_id,
                owner=args.owner,
                status=args.status,
                notes=args.notes,
                timestamp=args.timestamp,
                requires_logged=args.requires_logged,
                forbid=args.forbid,
                forbid_ips=args.forbid_ips,
            )
            if as_json:
                print(json.dumps(res, indent=2, sort_keys=True))
            else:
                print(f"appended line {res['line']}")
                print(f"prev sha256 {res['prev_sha256']}")
                print(f"row sha256 {res['row_sha256']}")
                print(f"ledger sha256 {res['ledger_sha256']}")
            return 0
        if args.cmd == "ledger-verify":
            rep = ledger.verify_ledger(Path(args.ledger), expected_head=args.expected_head)
            if as_json:
                print(json.dumps(rep, indent=2, sort_keys=True))
            else:
                _print_ledger_verify(rep)
            return 0 if rep["ok"] else 1
        if args.cmd == "rulings-index":
            res = ledger.rulings_index(
                Path(args.ledger),
                out=Path(args.out) if args.out else None,
                queue=Path(args.queue) if args.queue else None,
                stale_days=args.stale_days,
            )
            audit = res["queue_audit"]
            if as_json:
                out_obj = {k: v for k, v in res.items() if k != "index"}
                print(json.dumps(out_obj, indent=2, sort_keys=True))
            else:
                if not args.out:
                    sys.stdout.write(res["index"])
                else:
                    print(f"wrote {res['out']} ({res['rulings']} rulings, {res['active']} active)")
                if audit is not None:
                    print(
                        "queue audit: "
                        f"duplicates={len(audit['duplicate'])} stale={len(audit['stale'])} "
                        f"already_closed={len(audit['already_closed'])}"
                    )
            if audit is not None and args.fail_on_findings and not audit["clean"]:
                return 1
            return 0
        if args.cmd == "review-gate":
            res = review_gate.run_review_gate(
                Path(args.metrics),
                Path(args.gates),
                writer=args.writer,
                reviewer=args.reviewer,
                writer_verdict=args.writer_verdict,
                reviewer_verdict=args.reviewer_verdict,
                tiebreaker=args.tiebreaker,
                tiebreaker_verdict=args.tiebreaker_verdict,
                result_prose=Path(args.result) if args.result else None,
                prereg_path=Path(args.prereg) if args.prereg else None,
                out=Path(args.out) if args.out else None,
                force=args.force,
            )
            if as_json:
                out_obj = {k: v for k, v in res.items() if k != "review_md"}
                print(json.dumps(out_obj, indent=2, sort_keys=True))
            else:
                if not args.out:
                    sys.stdout.write(res["review_md"])
                else:
                    print(f"wrote {res['out']}")
                print(f"VERDICT: {res['verdict']}")
            return 0 if res["verdict"] != "FAIL" else 1
        if args.cmd == "cli-lock":
            cmd = list(args.command)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            if not cmd:
                _emit_error("ERROR", "cli-lock: no command given (use -- command ...)", as_json)
                return 2
            rec = cli_lock.run_locked(
                cmd,
                provider=args.provider,
                lock_dir=Path(args.lock_dir) if args.lock_dir else None,
                log_path=Path(args.log) if args.log else None,
                cooldown_min=args.cooldown_min,
                usage_pct=args.usage_pct,
                max_usage_pct=args.max_usage_pct,
                max_load=args.max_load,
                strip_api_keys=args.strip_api_keys,
                lock_timeout=args.lock_timeout,
            )
            summary = {
                k: rec.get(k)
                for k in (
                    "status",
                    "provider",
                    "wait_seconds",
                    "hold_seconds",
                    "reason",
                    "exit_code",
                    "stripped_env",
                    "warnings",
                )
            }
            if as_json:
                print(json.dumps(summary, indent=2, sort_keys=True))
            else:
                print(json.dumps(summary, sort_keys=True))
            code = rec.get("exit_code", 1)
            return code if code >= 0 else 128 - code
    except ledger.LedgerError as exc:
        _emit_error("REFUSED", str(exc), as_json)
        return 3
    except review_gate.ReviewGateError as exc:
        _emit_error("REFUSED", str(exc), as_json)
        return 4
    except attest.AttestationError as exc:
        _emit_error("REFUSED", str(exc), as_json)
        return 5
    except (OSError, ValueError) as exc:
        _emit_error("ERROR", str(exc), as_json)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
