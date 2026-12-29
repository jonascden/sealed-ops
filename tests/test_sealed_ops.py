"""Tests for sealed-ops (Python reference implementation)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
sys.path.insert(0, str(SRC))

from sealed_ops import cli_lock, ledger, packet, review_gate  # noqa: E402

HEADER = "REVIEW_ONLY / DERIVED_NOT_ACCEPTED"


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def make_packet(root: Path) -> Path:
    pk = root / "packet"
    packet.init_packet(pk, job_id="JOB-TEST", writer="writer-a", reviewer="auditor-b")
    (pk / "REVIEW.md").write_text(f"{HEADER}\n\nVERDICT: PASS\n", newline="\n")
    (pk / "output").mkdir()
    (pk / "output" / "data.csv").write_text("a,b\n1,2\n", newline="\n")
    return pk


class PacketTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.pk = make_packet(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_init_scaffolds_and_refuses_overwrite(self):
        p = self.root / "fresh"
        res = packet.init_packet(p, job_id="J-1")
        self.assertEqual(res["created"], ["CLAIM", "PREREG.md", "METRICS.json", "RESULT.md"])
        with self.assertRaises(FileExistsError):
            packet.init_packet(p, job_id="J-1")
        packet.init_packet(p, job_id="J-1", force=True)

    def test_seal_and_verify_sha256_default(self):
        res = packet.seal_packet(self.pk)
        self.assertEqual(res["algo"], "sha256")
        self.assertEqual(res["manifest"], "SHA256SUMS")
        self.assertEqual(res["files"], 6)
        manifest = (self.pk / "SHA256SUMS").read_bytes()
        self.assertNotIn(b"\r", manifest)
        rep = packet.verify_packet(self.pk, require_review_only=True)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["checksums"], "6/6")

    def test_seal_and_verify_md5_legacy(self):
        res = packet.seal_packet(self.pk, algo="md5")
        self.assertEqual(res["manifest"], "MD5SUMS")
        rep = packet.verify_packet(self.pk, algo="md5", require_review_only=True)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["checksums"], "6/6")

    def test_verify_is_read_only(self):
        packet.seal_packet(self.pk)
        before = {p: (sha256(p), p.stat().st_mtime_ns) for p in self.pk.rglob("*") if p.is_file()}
        packet.verify_packet(self.pk, require_review_only=True)
        after = {p: (sha256(p), p.stat().st_mtime_ns) for p in self.pk.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_reseal_refused(self):
        packet.seal_packet(self.pk)
        with self.assertRaises(FileExistsError):
            packet.seal_packet(self.pk)

    def test_seal_missing_required(self):
        (self.pk / "REVIEW.md").unlink()
        with self.assertRaises(ValueError):
            packet.seal_packet(self.pk)

    def test_crlf_manifest_rejected(self):
        packet.seal_packet(self.pk)
        m = self.pk / "SHA256SUMS"
        m.write_bytes(m.read_bytes().replace(b"\n", b"\r\n"))
        rep = packet.verify_packet(self.pk)
        self.assertFalse(rep["ok"])
        self.assertGreater(rep["cr_bytes"], 0)

    def test_seal_crlf_hint_and_normalize_lf(self):
        (self.pk / "RESULT.md").write_bytes(f"{HEADER}\r\n\r\n# Result\r\n".encode())
        with self.assertRaises(ValueError) as cm:
            packet.seal_packet(self.pk)
        self.assertIn("--normalize-lf", str(cm.exception))
        res = packet.seal_packet(self.pk, normalize_lf=True)
        self.assertEqual(res["normalized_files"], ["RESULT.md"])
        rep = packet.verify_packet(self.pk, require_review_only=True)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["cr_bytes"], 0)

    def test_unlisted_file_rejected(self):
        packet.seal_packet(self.pk)
        (self.pk / "extra.txt").write_text("late addition\n", newline="\n")
        rep = packet.verify_packet(self.pk)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["unlisted"], ["extra.txt"])

    def test_missing_file_rejected(self):
        packet.seal_packet(self.pk)
        (self.pk / "output" / "data.csv").unlink()
        rep = packet.verify_packet(self.pk)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["missing"], ["output/data.csv"])

    def test_checksum_mismatch(self):
        packet.seal_packet(self.pk)
        (self.pk / "METRICS.json").write_text('{"score": 0.6}\n', newline="\n")
        rep = packet.verify_packet(self.pk)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["checksums"], "5/6")

    def test_stray_artifacts_rejected(self):
        packet.seal_packet(self.pk)
        (self.pk / "__pycache__").mkdir()
        (self.pk / "__pycache__" / "worker.cpython-312.pyc").write_bytes(b"\x00")
        (self.pk / ".DS_Store").write_bytes(b"\x00")
        (self.pk / "._CLAIM").write_bytes(b"\x00")
        rep = packet.verify_packet(self.pk)
        self.assertFalse(rep["ok"])
        self.assertEqual(len(rep["stray"]), 3)
        self.assertTrue(any("__pycache__" in p for p in rep["problems"]))

    def test_seal_refuses_stray(self):
        (self.pk / ".DS_Store").write_bytes(b"\x00")
        with self.assertRaises(ValueError):
            packet.seal_packet(self.pk)

    def test_extension_cap(self):
        (self.pk / "blob.bin").write_bytes(b"\x01\x02")
        packet.seal_packet(self.pk)
        self.assertTrue(packet.verify_packet(self.pk)["ok"])
        rep = packet.verify_packet(self.pk, max_ext=[".bin=0"])
        self.assertFalse(rep["ok"])

    def test_review_only_header_required(self):
        (self.pk / "REVIEW.md").write_text("VERDICT: PASS\n", newline="\n")
        (self.pk / "RESULT.md").write_text("# Result\n", newline="\n")
        (self.pk / "CLAIM").write_text("Claim\n", newline="\n")
        packet.seal_packet(self.pk)
        self.assertTrue(packet.verify_packet(self.pk)["ok"])
        rep = packet.verify_packet(self.pk, require_review_only=True)
        self.assertFalse(rep["ok"])

    def test_pinned_input_mutation_detected(self):
        packet.seal_packet(self.pk)
        src = self.root / "input.csv"
        src.write_text("x\n1\n", newline="\n")
        pinned = self.root / "pinned.json"
        pinned.write_text(json.dumps({"files": {"input.csv": sha256(src)}}), newline="\n")
        rep = packet.verify_packet(self.pk, pinned_inputs=str(pinned))
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["pinned_inputs"][0]["status"], "UNCHANGED")
        src.write_text("x\n2\n", newline="\n")
        rep = packet.verify_packet(self.pk, pinned_inputs=str(pinned))
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["pinned_inputs"][0]["status"], "MUTATED")
        src.unlink()
        rep = packet.verify_packet(self.pk, pinned_inputs=json.dumps({str(src): "0" * 64}))
        self.assertEqual(rep["pinned_inputs"][0]["status"], "MISSING")

    def test_manifest_path_traversal_rejected(self):
        packet.seal_packet(self.pk)
        m = self.pk / "SHA256SUMS"
        m.write_text(m.read_text() + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ../outside\n", newline="\n")
        rep = packet.verify_packet(self.pk)
        self.assertFalse(rep["ok"])


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = Path(self.tmp.name) / "LANE-LEDGER.md"

    def tearDown(self):
        self.tmp.cleanup()

    def add(self, job, **kw):
        return ledger.append_row(self.ledger, job, kw.pop("owner", "planner"), kw.pop("status", "OPEN"), **kw)

    def test_append_creates_header_and_sha256_hashes(self):
        r = self.add("JOB-1", timestamp="2026-10-01T12:00:00Z")
        self.assertEqual(r["line"], 3)
        text = self.ledger.read_text()
        self.assertTrue(text.startswith(ledger.HEADER + "\n"))
        self.assertEqual(r["ledger_sha256"], hashlib.sha256(self.ledger.read_bytes()).hexdigest())
        self.assertEqual(r["prev_sha256"], ledger.GENESIS_HASH)
        expected_row_sha = ledger.compute_row_hash(ledger.GENESIS_HASH, "2026-10-01T12:00:00Z", "JOB-1", "planner", "OPEN", "-")
        self.assertEqual(r["row_sha256"], expected_row_sha)
        self.assertTrue(self.ledger.with_name("LANE-LEDGER.md.lock").exists())

    def test_ledger_verify_clean_and_corrupted(self):
        self.add("JOB-1", timestamp="2026-10-01T12:00:00Z")
        self.add("JOB-1-CLOSEOUT", status="CLOSED", timestamp="2026-10-01T13:00:00Z")
        rep = ledger.verify_ledger(self.ledger)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["rows"], 2)
        with open(self.ledger, "a", encoding="utf-8", newline="\n") as fh:
            fh.write("corrupted stray line\n")
        rep2 = ledger.verify_ledger(self.ledger)
        self.assertFalse(rep2["ok"])
        self.assertTrue(any("malformed" in p for p in rep2["problems"]))

    def test_append_only_prefix_preserved(self):
        self.add("JOB-1")
        before = self.ledger.read_bytes()
        self.add("JOB-2")
        self.assertTrue(self.ledger.read_bytes().startswith(before))

    def test_duplicate_job_rejected(self):
        self.add("JOB-1")
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-1")
        self.add("JOB-1-CLOSEOUT", status="CLOSED")
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-1-CLOSEOUT")

    def test_suffix_requires_base(self):
        with self.assertRaises(ledger.LedgerError):
            self.add("GHOST-SUPERSEDED")

    def test_closeout_gate(self):
        self.add("JOB-1", status="IN_PROGRESS")
        with self.assertRaises(ledger.LedgerError) as cm:
            self.add("JOB-1-CLOSEOUT", requires_logged=["JOB-1-AUDIT"])
        self.assertIn("close-out gate", str(cm.exception))
        self.add("JOB-1-AUDIT", status="PASS")
        r = self.add("JOB-1-CLOSEOUT", status="CLOSED", requires_logged=["JOB-1-AUDIT"])
        self.assertEqual(r["line"], 5)

    def test_cr_and_pipe_rejected(self):
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-1", notes="bad\rrow")
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-1", notes="a | b")

    def test_bad_timestamps(self):
        for i, ts in enumerate(["2026-10-01 12:00:00", "2026-10-01T12:00:00+00:00", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z"]):
            with self.assertRaises(ledger.LedgerError, msg=ts):
                self.add(f"JOB-TS-{i}", timestamp=ts)

    def test_forbidden_tokens_and_version_strings(self):
        # 4-part version strings must NOT false-positive.
        self.add("JOB-VER", notes="built v1.2.3.4 on Windows 10.0.19045.0")
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-1", notes="password=hunter2")
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-2", notes="copied from " + "/" + "home/example/file")
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-LAN", notes="reached 10.0.0.5")
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-PUB", notes="dns 8.8.8.8", forbid_ips=True)
        with self.assertRaises(ledger.LedgerError):
            self.add("JOB-3", notes="internal-codename", forbid=["internal-codename"])

    def test_concurrent_appends_serialized(self):
        env = dict(os.environ, PYTHONPATH=str(SRC))
        procs = [
            subprocess.Popen(
                [sys.executable, "-m", "sealed_ops", "ledger-append", str(self.ledger),
                 "--job-id", f"CONC-{i}", "--owner", "worker", "--status", "OPEN"],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for i in range(12)
        ]
        self.assertEqual([p.wait() for p in procs], [0] * 12)
        self.assertTrue(ledger.verify_ledger(self.ledger)["ok"])
        self.assertEqual(ledger.verify_ledger(self.ledger)["rows"], 12)

    def test_rulings_index_and_queue_audit(self):
        self.add("RULING-001", owner="founder", status="RULING", notes="Human approval required for release")
        self.add("RULING-002", owner="founder", status="RULING", notes="Old rule")
        self.add("RULING-002-SUPERSEDED", owner="founder", status="NOTE", notes="Replaced by RULING-003")
        self.add("JOB-A", status="IN_PROGRESS")
        self.add("JOB-A-CLOSEOUT", status="CLOSED")
        queue = Path(self.tmp.name) / "queue.json"
        queue.write_text(json.dumps({"items": [
            {"job_id": "JOB-A", "status": "IN_PROGRESS", "updated": "2026-10-05T00:00:00Z"},
            {"job_id": "JOB-B", "status": "QUEUED", "updated": "2026-10-05T00:00:00Z"},
            {"job_id": "JOB-B", "status": "QUEUED", "updated": "2026-10-05T00:00:00Z"},
            {"job_id": "JOB-C", "status": "QUEUED", "updated": "2026-01-01T00:00:00Z"},
        ]}))
        lb, qb = self.ledger.read_bytes(), queue.read_bytes()
        out = Path(self.tmp.name) / "RULINGS-INDEX.md"
        res = ledger.rulings_index(self.ledger, out=out, queue=queue, stale_days=7,
                                   now=datetime(2026, 10, 6, tzinfo=timezone.utc))
        self.assertEqual(res["rulings"], 2)
        self.assertEqual(res["active"], 1)
        idx = out.read_text()
        self.assertIn("| SUPERSEDED |", idx)
        self.assertIn("| ACTIVE |", idx)
        audit = res["queue_audit"]
        self.assertEqual(audit["duplicate"], ["JOB-B"])
        self.assertEqual(audit["stale"], ["JOB-C"])
        self.assertEqual(audit["already_closed"], ["JOB-A"])
        self.assertFalse(audit["clean"])
        self.assertEqual(self.ledger.read_bytes(), lb)
        self.assertEqual(queue.read_bytes(), qb)


class ReviewGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.gates = self.root / "gates.json"
        self.gates.write_text(json.dumps({"gates": [
            {"id": "G1", "metric": "ratio", "op": "<=", "limit": 1.0},
            {"id": "G2", "metric": "coverage", "op": ">=", "limit": 0.95},
            {"id": "G3", "metric": "delta", "op": "==", "limit": 0},
            {"id": "G4", "metric": "nested.count", "op": "!=", "limit": 0},
        ]}))

    def tearDown(self):
        self.tmp.cleanup()

    def metrics(self, **kw):
        data = {"ratio": 0.5, "coverage": 0.99, "delta": 0, "nested": {"count": 3}}
        data.update(kw)
        p = self.root / "METRICS.json"
        p.write_text(json.dumps(data), newline="\n")
        return p

    def test_pass(self):
        out = self.root / "REVIEW.md"
        r = review_gate.run_review_gate(self.metrics(), self.gates, "writer-a", "auditor-b", out=out)
        self.assertEqual(r["verdict"], "PASS")
        text = out.read_text()
        self.assertTrue(text.startswith(HEADER))
        self.assertIn("VERDICT: PASS", text)

    def test_self_review_rejected(self):
        with self.assertRaises(review_gate.ReviewGateError):
            review_gate.run_review_gate(self.metrics(), self.gates, "Writer-A", "writer-a")

    def test_rounding_masked_boundary(self):
        r = review_gate.run_review_gate(self.metrics(ratio=1.0001), self.gates, "w", "r",
                                        writer_verdict="PASS", reviewer_verdict="PASS")
        self.assertEqual(r["verdict"], "FAIL")
        g1 = r["gates"][0]
        self.assertFalse(g1["passed"])
        self.assertTrue(g1.get("rounding_masked"))
        self.assertEqual(g1["margin"], "-0.0001")

    def test_missing_metric_fails(self):
        p = self.root / "METRICS.json"
        p.write_text(json.dumps({"ratio": 0.1}), newline="\n")
        r = review_gate.run_review_gate(p, self.gates, "w", "r")
        self.assertEqual(r["verdict"], "FAIL")

    def test_disagreement_needs_tiebreaker(self):
        with self.assertRaises(review_gate.ReviewGateError):
            review_gate.run_review_gate(self.metrics(), self.gates, "w", "r",
                                        writer_verdict="PASS", reviewer_verdict="FAIL")
        r = review_gate.run_review_gate(self.metrics(), self.gates, "w", "r",
                                        writer_verdict="PASS", reviewer_verdict="PASS_WITH_NOTES",
                                        tiebreaker="third-model", tiebreaker_verdict="PASS_WITH_NOTES")
        self.assertTrue(r["tiebreak_used"])
        self.assertEqual(r["verdict"], "PASS_WITH_NOTES")

    def test_prereg_fenced_gates(self):
        prereg = self.root / "PREREG.md"
        prereg.write_text("# PREREG\n\n```json-gates\n" + self.gates.read_text() + "```\n", newline="\n")
        self.assertEqual(len(review_gate.load_gates(prereg)), 4)

    def test_refuse_overwrite_and_promotion_prose(self):
        out = self.root / "REVIEW.md"
        res = self.root / "RESULT.md"
        res.write_text("All checks pass; ready to ship.\n", newline="\n")
        r = review_gate.run_review_gate(self.metrics(), self.gates, "w", "r", result_prose=res, out=out)
        self.assertEqual(r["verdict"], "PASS_WITH_NOTES")
        with self.assertRaises(review_gate.ReviewGateError):
            review_gate.run_review_gate(self.metrics(), self.gates, "w", "r", out=out)


class CliLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def run_lock(self, *args, env=None):
        e = dict(os.environ, PYTHONPATH=str(SRC))
        if env:
            e.update(env)
        return subprocess.run(
            [sys.executable, "-m", "sealed_ops", "cli-lock", "--lock-dir", str(self.dir), *args],
            env=e, capture_output=True, text=True)

    def log(self):
        return [json.loads(l) for l in (self.dir / "cli-lock-runs.jsonl").read_text().splitlines()]

    def test_runs_logs_and_exit_code(self):
        p = self.run_lock("--provider", "hosted-planner", "--json", "--", sys.executable, "-c", "print('hi')")
        self.assertEqual(p.returncode, 0, p.stderr)
        rec = self.log()[-1]
        for key in ("acquired_at", "released_at", "wait_seconds", "hold_seconds", "pid", "load1_before", "exit_code"):
            self.assertIn(key, rec)
        p2 = self.run_lock("--", sys.executable, "-c", "raise SystemExit(9)")
        self.assertEqual(p2.returncode, 9)

    def test_mutex_serializes(self):
        marker = self.dir / "order.txt"
        code = (
            "import sys,time\n"
            "f=open(sys.argv[1],'a')\n"
            "f.write('S'+sys.argv[2]+'\\n'); f.flush()\n"
            "time.sleep(0.3)\n"
            "f.write('E'+sys.argv[2]+'\\n'); f.close()\n"
        )
        env = dict(os.environ, PYTHONPATH=str(SRC))
        procs = [
            subprocess.Popen([sys.executable, "-m", "sealed_ops", "cli-lock", "--lock-dir", str(self.dir),
                              "--provider", "shared", "--", sys.executable, "-c", code, str(marker), str(i)], env=env)
            for i in range(3)
        ]
        for p in procs:
            self.assertEqual(p.wait(), 0)
        lines = marker.read_text().split()
        for i in range(0, 6, 2):
            self.assertEqual(lines[i][0], "S")
            self.assertEqual(lines[i + 1], "E" + lines[i][1])

    def test_cooldown_usage_load_and_strip_keys(self):
        a = self.run_lock("--provider", "p", "--cooldown-min", "60", "--", sys.executable, "-c", "pass")
        self.assertEqual(a.returncode, 0)
        b = self.run_lock("--provider", "p", "--cooldown-min", "60", "--", sys.executable, "-c", "pass")
        self.assertEqual(b.returncode, cli_lock.EXIT_COOLDOWN)
        u = self.run_lock("--usage-pct", "80", "--", sys.executable, "-c", "pass")
        self.assertEqual(u.returncode, cli_lock.EXIT_USAGE_CAP)
        if hasattr(os, "getloadavg"):
            ld = self.run_lock("--max-load", "-1", "--", sys.executable, "-c", "pass")
            self.assertEqual(ld.returncode, cli_lock.EXIT_LOAD)
        out = self.dir / "env.txt"
        code = "import os,sys; open(sys.argv[1],'w').write(','.join(k for k in os.environ if k.endswith('_API_KEY')))"
        keys = {k: "placeholder" for k in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "XAI_API_KEY")}
        sk = self.run_lock("--strip-api-keys", "--", sys.executable, "-c", code, str(out), env=keys)
        self.assertEqual(sk.returncode, 0, sk.stderr)
        self.assertEqual(out.read_text(), "")


class CliJsonAndDemoTests(unittest.TestCase):
    def test_json_on_all_subcommands(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            env = dict(os.environ, PYTHONPATH=str(SRC))
            def run_so(*args):
                return subprocess.run([sys.executable, "-m", "sealed_ops", *args], env=env, capture_output=True, text=True)

            pk = d / "pkt"
            r = run_so("init", str(pk), "--job-id", "J-JSON", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["job_id"], "J-JSON")

            r = run_so("review-gate", "--metrics", str(pk / "METRICS.json"), "--gates", str(pk / "PREREG.md"),
                       "--writer", "w", "--reviewer", "r", "--out", str(pk / "REVIEW.md"), "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["verdict"], "PASS")

            r = run_so("seal", str(pk), "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["manifest"], "SHA256SUMS")

            r = run_so("verify", str(pk), "--require-review-only", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(json.loads(r.stdout)["ok"])

            lp = d / "LANE-LEDGER.md"
            r = run_so("ledger-append", str(lp), "--job-id", "RULING-1", "--owner", "founder", "--status", "RULING", "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(len(json.loads(r.stdout)["ledger_sha256"]), 64)

            r = run_so("ledger-verify", str(lp), "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(json.loads(r.stdout)["ok"])

            r = run_so("rulings-index", str(lp), "--json")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["rulings"], 1)

            r = run_so("cli-lock", "--lock-dir", str(d / "locks"), "--json", "--", sys.executable, "-c", "pass")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["status"], "RAN")

    @unittest.skipIf(os.name == "nt", "POSIX shell demo script")
    def test_demo_runs_clean(self):
        demo = REPO / "examples" / "etl-release-pipeline" / "run_demo.sh"
        p = subprocess.run(["bash", str(demo)], capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("DEMO: PASS", p.stdout)




class HardeningAndAttestationTests(unittest.TestCase):
    def test_python310_ast_syntax_audit(self):
        import ast
        repo = Path(__file__).resolve().parents[1]
        py_files = (
            list((repo / "src").rglob("*.py"))
            + list((repo / "tests").rglob("*.py"))
            + list((repo / "examples").rglob("*.py"))
        )
        self.assertGreater(len(py_files), 5)
        for pf in py_files:
            src = pf.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(pf), feature_version=(3, 10))
            for node in ast.walk(tree):
                if isinstance(node, ast.FormattedValue):
                    seg = ast.get_source_segment(src, node.value) or ""
                    self.assertNotIn(
                        "\\",
                        seg,
                        f"Python 3.10 incompatible backslash in f-string expression in {pf}:{node.lineno}: {seg}",
                    )

    def test_ledger_hash_chain_tamper_detection_and_expected_head(self):
        with tempfile.TemporaryDirectory() as d:
            lp = Path(d) / "LANE-LEDGER.md"
            r1 = ledger.append_row(lp, "JOB-1", "planner", "OPEN", timestamp="2026-10-01T10:00:00Z")
            r2 = ledger.append_row(lp, "JOB-2", "worker", "PASS", timestamp="2026-10-01T11:00:00Z")
            r3 = ledger.append_row(lp, "JOB-3", "auditor", "CLOSED", timestamp="2026-10-01T12:00:00Z")
            self.assertEqual(r1["prev_sha256"], ledger.GENESIS_HASH)
            self.assertEqual(r2["prev_sha256"], r1["row_sha256"])
            self.assertEqual(r3["prev_sha256"], r2["row_sha256"])

            ok_rep = ledger.verify_ledger(lp, expected_head=r3["row_sha256"])
            self.assertTrue(ok_rep["ok"], ok_rep["problems"])
            self.assertEqual(ok_rep["head_sha256"], r3["row_sha256"])

            bad_head = ledger.verify_ledger(lp, expected_head="f" * 64)
            self.assertFalse(bad_head["ok"])
            self.assertTrue(any("expected head mismatch" in p for p in bad_head["problems"]))

            orig_lines = lp.read_text(encoding="utf-8").splitlines(keepends=True)

            # Edit row 1 note -> fails ROW_SHA256
            edited = list(orig_lines)
            edited[2] = edited[2].replace("| - |", "| tampered |")
            lp.write_text("".join(edited), encoding="utf-8", newline="\n")
            rep_edit = ledger.verify_ledger(lp)
            self.assertFalse(rep_edit["ok"])
            self.assertTrue(any("ROW_SHA256 mismatch" in p for p in rep_edit["problems"]))

            # Delete row 1 -> fails PREV_SHA256 chain continuity
            deleted = orig_lines[:2] + orig_lines[3:]
            lp.write_text("".join(deleted), encoding="utf-8", newline="\n")
            rep_del = ledger.verify_ledger(lp)
            self.assertFalse(rep_del["ok"])
            self.assertTrue(any("hash chain broken" in p for p in rep_del["problems"]))

            # Reorder row 1 and row 2 -> fails chain continuity
            reordered = orig_lines[:2] + [orig_lines[3], orig_lines[2]] + orig_lines[4:]
            lp.write_text("".join(reordered), encoding="utf-8", newline="\n")
            rep_reord = ledger.verify_ledger(lp)
            self.assertFalse(rep_reord["ok"])
            self.assertTrue(any("hash chain broken" in p for p in rep_reord["problems"]))

    def test_prereg_commit_and_hash_bound_review_verify(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            pk = d / "pkt"
            lp = d / "LANE-LEDGER.md"
            packet.init_packet(pk, job_id="BIND-1", writer="worker-a", reviewer="auditor-b")

            pr = ledger.prereg_commit(
                pk / "PREREG.md", lp, job_id="BIND-1-PREREG", owner="planner",
                timestamp="2026-10-01T10:00:00Z",
            )
            self.assertEqual(pr["prereg_sha256"], packet.hash_file(pk / "PREREG.md", "sha256"))
            self.assertTrue(ledger.verify_ledger(lp, expected_head=pr["row_sha256"])["ok"])

            rg = review_gate.run_review_gate(
                pk / "METRICS.json", pk / "PREREG.md",
                writer="worker-a", reviewer="auditor-b",
                writer_verdict="PASS", reviewer_verdict="PASS",
                out=pk / "REVIEW.md",
            )
            self.assertEqual(rg["verdict"], "PASS")
            self.assertEqual(rg["metrics_sha256"], packet.hash_file(pk / "METRICS.json", "sha256"))
            self.assertEqual(rg["prereg_sha256"], packet.hash_file(pk / "PREREG.md", "sha256"))
            packet.seal_packet(pk)

            v_ok = packet.verify_packet(pk, require_review_only=True, require_verdict="PASS")
            self.assertTrue(v_ok["ok"], v_ok["problems"])

            v_wrong = packet.verify_packet(pk, require_review_only=True, require_verdict="FAIL")
            self.assertFalse(v_wrong["ok"])
            self.assertTrue(any("verdict mismatch" in p for p in v_wrong["problems"]))

            # Mutate METRICS.json and re-seal without re-running review-gate -> must fail hash binding
            (pk / "METRICS.json").write_text('{"row_count_delta": 0, "rejected_rows": 0, "extra": 1}\n', encoding="utf-8", newline="\n")
            packet.seal_packet(pk, force=True)
            v_tamper = packet.verify_packet(pk, require_review_only=True, require_verdict="PASS")
            self.assertFalse(v_tamper["ok"])
            self.assertTrue(any("METRICS_SHA256 mismatch" in p for p in v_tamper["problems"]))

    def test_huge_decimal_rounding_guard(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            m = d / "METRICS.json"
            g = d / "gates.json"
            m.write_text('{"huge": 1e30}\n', encoding="utf-8", newline="\n")
            g.write_text('{"gates": [{"id": "G1", "metric": "huge", "op": "<=", "limit": "1e29"}]}\n', encoding="utf-8", newline="\n")
            res = review_gate.run_review_gate(m, g, writer="w", reviewer="r")
            self.assertEqual(res["verdict"], "FAIL")
            self.assertFalse(res["gates"][0]["passed"])
            # Also directly test huge value within < 1 of limit (Decimal.quantize would raise InvalidOperation)
            from decimal import Decimal
            self.assertIsNone(review_gate._rounding_masked(Decimal("1e30"), Decimal("1e30") - Decimal("0.1"), False))

    def test_schema_conformance_stdlib(self):
        repo = Path(__file__).resolve().parents[1]
        metrics_schema = json.loads((repo / "schemas/metrics.schema.json").read_text(encoding="utf-8"))
        gates_schema = json.loads((repo / "schemas/gates.schema.json").read_text(encoding="utf-8"))
        pinned_schema = json.loads((repo / "schemas/pinned.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(metrics_schema["type"], "object")
        self.assertEqual(gates_schema["required"], ["gates"])
        self.assertIn("oneOf", pinned_schema)

        # Validate examples/etl-release-pipeline/gates.json against gates.schema.json rules
        eg = json.loads((repo / "examples/etl-release-pipeline/gates.json").read_text(encoding="utf-8"))
        self.assertIsInstance(eg, dict)
        self.assertEqual(set(eg.keys()), {"gates"})
        valid_ops = set(gates_schema["properties"]["gates"]["items"]["properties"]["op"]["enum"])
        allowed_gate_keys = set(gates_schema["properties"]["gates"]["items"]["properties"].keys())
        self.assertGreaterEqual(len(eg["gates"]), 1)
        for gate in eg["gates"]:
            self.assertTrue({"metric", "op", "limit"} <= set(gate.keys()))
            self.assertTrue(set(gate.keys()) <= allowed_gate_keys)
            self.assertIn(gate["op"], valid_ops)
            self.assertIsInstance(gate["limit"], (int, float, str))

        # Validate init METRICS.json against metrics.schema.json
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "pkt"
            packet.init_packet(pk, job_id="SCH-1")
            mdata = json.loads((pk / "METRICS.json").read_text(encoding="utf-8"))
            self.assertIsInstance(mdata, dict)
            self.assertEqual(mdata["schema"], "sealed-ops.metrics/v1")
            for k, v in mdata.items():
                if k != "schema":
                    self.assertIsInstance(v, (int, float, str, bool, dict, list))

        # Validate attack.schema.json and defend.schema.json structure + worked example
        attack_schema = json.loads((repo / "schemas/attack.schema.json").read_text(encoding="utf-8"))
        defend_schema = json.loads((repo / "schemas/defend.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(attack_schema["type"], "object")
        self.assertIs(attack_schema["additionalProperties"], False)
        self.assertEqual(defend_schema["type"], "object")
        self.assertIs(defend_schema["additionalProperties"], False)
        self.assertIn("attack_id", attack_schema["required"])
        self.assertIn("defend_id", defend_schema["required"])
        self.assertIn("verdict", defend_schema["required"])

        from sealed_ops import defend
        ex_pkt = repo / "examples/attack-defend"
        drep = defend.check_defend(ex_pkt, strict=True)
        self.assertTrue(drep["ok"], drep["problems"])
        vrep = packet.verify_packet(ex_pkt, require_review_only=True, require_verdict="PASS", require_defend=True)
        self.assertTrue(vrep["ok"], vrep["problems"])

    def test_ssh_ed25519_attest_and_verify_signer(self):
        import shutil
        if not shutil.which("ssh-keygen"):
            self.skipTest("ssh-keygen not installed")
        from sealed_ops import attest
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            pk = d / "pkt"
            packet.init_packet(pk, job_id="SIGN-1", writer="worker-a", reviewer="auditor-b")
            review_gate.run_review_gate(
                pk / "METRICS.json", pk / "PREREG.md",
                writer="worker-a", reviewer="auditor-b",
                writer_verdict="PASS", reviewer_verdict="PASS",
                out=pk / "REVIEW.md",
            )
            packet.seal_packet(pk)

            key = d / "auditor_ed25519"
            gen = subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                capture_output=True, text=True,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)
            pub = (d / "auditor_ed25519.pub").read_text(encoding="utf-8").strip()
            allowed = d / "allowed_signers"
            allowed.write_text(f"auditor@example.com {pub}\n", encoding="utf-8", newline="\n")

            att = attest.create_attestation(pk, sign_key=key)
            self.assertTrue(att["signed"])
            self.assertTrue((pk / "ATTESTATION.json").is_file())
            self.assertTrue((pk / "ATTESTATION.json.sig").is_file())

            # Verify passes with valid signer + verdict (and ATTESTATION sidecars are not flagged unlisted)
            rep = packet.verify_packet(
                pk,
                require_review_only=True,
                require_verdict="PASS",
                require_signer="auditor@example.com",
                allowed_signers=allowed,
            )
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertTrue(rep["attestation"]["signature_ok"])
            self.assertEqual(rep["attestation"]["subjects_verified"], 4)

            # Wrong signer identity fails
            rep_bad_id = packet.verify_packet(
                pk, require_signer="wrong@example.com", allowed_signers=allowed,
            )
            self.assertFalse(rep_bad_id["ok"])
            self.assertTrue(any("SSH signature verification failed" in p for p in rep_bad_id["problems"]))

            # Tampered ATTESTATION.json fails signature
            orig_att = (pk / "ATTESTATION.json").read_text(encoding="utf-8")
            (pk / "ATTESTATION.json").write_text(orig_att.replace("PASS", "FAIL"), encoding="utf-8", newline="\n")
            rep_tamper_att = packet.verify_packet(
                pk, require_signer="auditor@example.com", allowed_signers=allowed,
            )
            self.assertFalse(rep_tamper_att["ok"])
            self.assertTrue(any("SSH signature verification failed" in p for p in rep_tamper_att["problems"]))



class AttackDefendTests(unittest.TestCase):
    def _make_packet(self, root: Path, *, findings=None, dispositions=None, verdict="MITIGATED",
                     worker="worker-agent", attacker="attacker-agent", defender="defender-agent",
                     attack_ts="2026-12-26T18:00:00Z", defend_ts="2026-12-26T18:10:00Z",
                     ev_bindings=None, use_json_files=False, seal=False):
        import hashlib
        packet.init_packet(root, job_id="AD-TEST", writer=worker, reviewer="reviewer-agent")
        ev_dir = root / "evidence"
        ev_dir.mkdir(exist_ok=True)
        ev_file = ev_dir / "retest.log"
        ev_file.write_text("retest=PASS\n", encoding="utf-8", newline="\n")
        ev_sha = hashlib.sha256(ev_file.read_bytes()).hexdigest()
        metrics_sha = hashlib.sha256((root / "METRICS.json").read_bytes()).hexdigest()
        prereg_sha = hashlib.sha256((root / "PREREG.md").read_bytes()).hexdigest()

        if findings is None:
            findings = [
                {"id": "A1", "severity": "high", "target": "METRICS.json", "claim": "Boundary check missing"}
            ]
        attack_obj = {
            "attack_id": "ATTACK-AD-01",
            "packet": str(root.name),
            "worker": worker,
            "attacker": attacker,
            "metrics_sha256": metrics_sha,
            "prereg_sha256": prereg_sha,
            "timestamp": attack_ts,
            "findings": findings,
        }
        if use_json_files:
            atk_path = root / "ATTACK.json"
            atk_path.write_text(json.dumps(attack_obj, indent=2) + "\n", encoding="utf-8", newline="\n")
        else:
            atk_path = root / "ATTACK.md"
            atk_path.write_text(
                "# ATTACK\n\n```json-attack\n" + json.dumps(attack_obj, indent=2) + "\n```\n",
                encoding="utf-8", newline="\n",
            )
        attack_sha = hashlib.sha256(atk_path.read_bytes()).hexdigest()

        if dispositions is None:
            dispositions = [
                {
                    "attack_id": "A1",
                    "disposition": "mitigated",
                    "evidence_type": "retest-log",
                    "evidence_location": "evidence/retest.log",
                    "evidence_sha256": ev_sha,
                    "residual_risk": "none",
                    "steering_note": "Add check to next prereg",
                }
            ]
        defend_obj = {
            "defend_id": "DEFEND-AD-01",
            "packet": str(root.name),
            "defender": defender,
            "responds_to": "ATTACK-AD-01",
            "attack_sha256": attack_sha,
            "timestamp": defend_ts,
            "dispositions": dispositions,
            "verdict": verdict,
        }
        if ev_bindings is not None:
            defend_obj["evidence_bindings"] = ev_bindings
        else:
            defend_obj["evidence_bindings"] = {"evidence/retest.log": ev_sha}

        if use_json_files:
            dfd_path = root / "DEFEND.json"
            dfd_path.write_text(json.dumps(defend_obj, indent=2) + "\n", encoding="utf-8", newline="\n")
        else:
            dfd_path = root / "DEFEND.md"
            dfd_path.write_text(
                "# DEFEND\n\n```json-defend\n" + json.dumps(defend_obj, indent=2) + "\n```\n",
                encoding="utf-8", newline="\n",
            )

        if seal:
            review_gate.run_review_gate(
                root / "METRICS.json", root / "PREREG.md",
                prereg_path=root / "PREREG.md",
                writer=worker, reviewer="reviewer-agent",
                out=root / "REVIEW.md",
            )
            packet.seal_packet(root)
        return atk_path, dfd_path, ev_sha

    def test_valid_pass_md_and_json(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "p1"
            self._make_packet(pk)
            rep = defend.check_defend(pk)
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertEqual(rep["verdict"], "MITIGATED")
            self.assertTrue(rep["identities"]["distinct"])
            self.assertTrue(all(rep["hashes_checked"].values()))
            self.assertEqual(rep["evidence_checked"], {"A1": True})

            pk2 = Path(d) / "p2"
            atk, dfd, _ = self._make_packet(pk2, use_json_files=True)
            rep2 = defend.check_defend(pk2, attack_path=atk, defend_path=dfd)
            self.assertTrue(rep2["ok"], rep2["problems"])

    def test_missing_high_and_strict_medium(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "p"
            self._make_packet(
                pk,
                findings=[
                    {"id": "A1", "severity": "high", "target": "METRICS.json", "claim": "high issue"},
                    {"id": "A2", "severity": "medium", "target": "RESULT.md", "claim": "med issue"},
                ],
                dispositions=[],
            )
            rep = defend.check_defend(pk)
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["findings"]["unresolved_ids"], ["A1"])

            rep_strict = defend.check_defend(pk, strict=True)
            self.assertFalse(rep_strict["ok"])
            self.assertEqual(rep_strict["findings"]["unresolved_ids"], ["A1", "A2"])

    def test_critical_wont_fix_deferred_and_accepted_risk(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            for disp in ("wont-fix", "deferred"):
                pk = Path(d) / f"crit-{disp}"
                self._make_packet(
                    pk,
                    findings=[{"id": "C1", "severity": "critical", "target": "METRICS.json", "claim": "crit"}],
                    dispositions=[{"attack_id": "C1", "disposition": disp, "evidence_type": "note",
                                   "residual_risk": "critical", "steering_note": "later"}],
                    verdict="PARTIAL",
                )
                rep = defend.check_defend(pk)
                self.assertFalse(rep["ok"])
                self.assertTrue(any("cannot have disposition" in p for p in rep["problems"]))

            pk_ar = Path(d) / "crit-ar"
            self._make_packet(
                pk_ar,
                findings=[{"id": "C1", "severity": "critical", "target": "METRICS.json", "claim": "crit"}],
                dispositions=[{
                    "attack_id": "C1",
                    "disposition": "accepted-risk",
                    "evidence_type": "ruling",
                    "residual_risk": "medium",
                    "approved_by": "human-operator",
                }],
                verdict="ACCEPTED-RISK",
            )
            rep_no_flag = defend.check_defend(pk_ar, allow_critical_accepted_risk=False)
            self.assertFalse(rep_no_flag["ok"])
            rep_with_flag = defend.check_defend(pk_ar, allow_critical_accepted_risk=True)
            self.assertTrue(rep_with_flag["ok"], rep_with_flag["problems"])

            # Without approval fails even with flag
            pk_ar_no_app = Path(d) / "crit-ar-noapp"
            self._make_packet(
                pk_ar_no_app,
                findings=[{"id": "C1", "severity": "critical", "target": "METRICS.json", "claim": "crit"}],
                dispositions=[{
                    "attack_id": "C1",
                    "disposition": "accepted-risk",
                    "evidence_type": "ruling",
                    "residual_risk": "medium",
                }],
                verdict="ACCEPTED-RISK",
            )
            rep_no_app = defend.check_defend(pk_ar_no_app, allow_critical_accepted_risk=True)
            self.assertFalse(rep_no_app["ok"])

    def test_high_deferred_requires_residual_and_steering(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            pk_bad = Path(d) / "h-bad"
            self._make_packet(
                pk_bad,
                findings=[
                    {"id": "A1", "severity": "high", "target": "METRICS.json", "claim": "c1"},
                    {"id": "A2", "severity": "medium", "target": "RESULT.md", "claim": "c2"},
                ],
                dispositions=[
                    {"attack_id": "A1", "disposition": "deferred", "evidence_type": "ticket"},
                ],
                verdict="PARTIAL",
            )
            rep_bad = defend.check_defend(pk_bad)
            self.assertFalse(rep_bad["ok"])
            self.assertTrue(any("residual_risk and steering_note" in p for p in rep_bad["problems"]))

            pk_ok = Path(d) / "h-ok"
            _, _, ev_sha = self._make_packet(
                pk_ok,
                findings=[
                    {"id": "A1", "severity": "high", "target": "METRICS.json", "claim": "c1"},
                    {"id": "A2", "severity": "medium", "target": "RESULT.md", "claim": "c2"},
                ],
                dispositions=[
                    {
                        "attack_id": "A1",
                        "disposition": "deferred",
                        "evidence_type": "ticket",
                        "residual_risk": "low",
                        "steering_note": "Fix in v0.5",
                    },
                ],
                verdict="PARTIAL",
            )
            # Add a mitigated A2 so PARTIAL verdict isn't inflated
            dfd_text = (pk_ok / "DEFEND.md").read_text(encoding="utf-8")
            block = dfd_text.split("```json-defend\n")[1].split("\n```")[0]
            obj = json.loads(block)
            obj["dispositions"].append({
                "attack_id": "A2",
                "disposition": "mitigated",
                "evidence_type": "retest-log",
                "evidence_location": "evidence/retest.log",
                "evidence_sha256": ev_sha,
            })
            (pk_ok / "DEFEND.md").write_text(
                "# DEFEND\n\n```json-defend\n" + json.dumps(obj, indent=2) + "\n```\n",
                encoding="utf-8", newline="\n",
            )
            rep_ok = defend.check_defend(pk_ok)
            self.assertTrue(rep_ok["ok"], rep_ok["problems"])

    def test_identity_collision_and_placeholder(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            pk1 = Path(d) / "col"
            self._make_packet(pk1, worker="Agent-A", attacker="agent-a", defender="defender-b")
            rep1 = defend.check_defend(pk1)
            self.assertFalse(rep1["ok"])
            self.assertFalse(rep1["identities"]["distinct"])

            pk2 = Path(d) / "ph"
            self._make_packet(pk2, worker="worker-a", attacker="unknown", defender="defender-b")
            rep2 = defend.check_defend(pk2)
            self.assertFalse(rep2["ok"])
            self.assertFalse(rep2["identities"]["distinct"])

    def test_hash_mismatches(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "hm"
            self._make_packet(pk)
            # Mutate METRICS.json, PREREG.md, and evidence/retest.log after ATTACK/DEFEND
            (pk / "METRICS.json").write_text('{"schema":"sealed-ops.metrics/v1","x":1}\n', encoding="utf-8", newline="\n")
            (pk / "PREREG.md").write_text("# tampered\n", encoding="utf-8", newline="\n")
            (pk / "evidence/retest.log").write_text("tampered\n", encoding="utf-8", newline="\n")
            (pk / "ATTACK.md").write_text((pk / "ATTACK.md").read_text(encoding="utf-8") + "\n# extra\n", encoding="utf-8", newline="\n")
            rep = defend.check_defend(pk)
            self.assertFalse(rep["ok"])
            self.assertFalse(rep["hashes_checked"]["ATTACK"])
            self.assertFalse(rep["hashes_checked"]["METRICS.json"])
            self.assertFalse(rep["hashes_checked"]["PREREG.md"])
            self.assertFalse(rep["hashes_checked"]["evidence_bindings"])
            self.assertFalse(rep["evidence_checked"]["A1"])

    def test_path_traversal_and_symlink_escape(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            outside = Path(d) / "outside.txt"
            outside.write_text("secret\n", encoding="utf-8", newline="\n")
            import hashlib
            out_sha = hashlib.sha256(outside.read_bytes()).hexdigest()

            pk1 = Path(d) / "trav"
            self._make_packet(
                pk1,
                dispositions=[{
                    "attack_id": "A1",
                    "disposition": "mitigated",
                    "evidence_type": "log",
                    "evidence_location": "../outside.txt",
                    "evidence_sha256": out_sha,
                }],
                ev_bindings={"../outside.txt": out_sha},
            )
            rep1 = defend.check_defend(pk1)
            self.assertFalse(rep1["ok"])
            self.assertFalse(rep1["evidence_checked"]["A1"])
            self.assertFalse(rep1["hashes_checked"]["evidence_bindings"])

            if os.name != "nt":
                pk2 = Path(d) / "sym"
                self._make_packet(pk2)
                sym = pk2 / "evidence" / "link.log"
                sym.symlink_to(outside)
                dfd_text = (pk2 / "DEFEND.md").read_text(encoding="utf-8")
                block = dfd_text.split("```json-defend\n")[1].split("\n```")[0]
                obj = json.loads(block)
                obj["dispositions"][0]["evidence_location"] = "evidence/link.log"
                obj["dispositions"][0]["evidence_sha256"] = out_sha
                obj["evidence_bindings"] = {"evidence/link.log": out_sha}
                (pk2 / "DEFEND.md").write_text(
                    "# DEFEND\n\n```json-defend\n" + json.dumps(obj, indent=2) + "\n```\n",
                    encoding="utf-8", newline="\n",
                )
                rep2 = defend.check_defend(pk2)
                self.assertFalse(rep2["ok"])
                self.assertFalse(rep2["evidence_checked"]["A1"])

    def test_self_citation_rejected(self):
        from sealed_ops import defend
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "sc"
            atk, dfd, _ = self._make_packet(pk)
            atk_sha = hashlib.sha256(atk.read_bytes()).hexdigest()
            dfd_text = dfd.read_text(encoding="utf-8")
            block = dfd_text.split("```json-defend\n")[1].split("\n```")[0]
            obj = json.loads(block)
            obj["dispositions"][0]["evidence_location"] = "ATTACK.md"
            obj["dispositions"][0]["evidence_sha256"] = atk_sha
            dfd.write_text("# DEFEND\n\n```json-defend\n" + json.dumps(obj, indent=2) + "\n```\n",
                           encoding="utf-8", newline="\n")
            rep = defend.check_defend(pk)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("self-citation" in p for p in rep["problems"]))

    def test_duplicate_json_keys_rejected(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "dup"
            self._make_packet(pk)
            (pk / "DEFEND.md").write_text(
                '# DEFEND\n\n```json-defend\n{"verdict":"FAIL","verdict":"MITIGATED"}\n```\n',
                encoding="utf-8", newline="\n",
            )
            with self.assertRaises(defend.DefendParseError):
                defend.check_defend(pk)

    def test_verdict_inflation_and_stale_timestamp(self):
        from sealed_ops import defend
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "vi"
            _, _, ev_sha = self._make_packet(
                pk,
                dispositions=[{
                    "attack_id": "A1",
                    "disposition": "partial",
                    "evidence_type": "log",
                    "evidence_location": "evidence/retest.log",
                    "evidence_sha256": ev_sha if False else "0" * 64,
                }],
                verdict="MITIGATED",
                attack_ts="2026-12-26T18:10:00Z",
                defend_ts="2026-12-26T18:00:00Z",
            )
            rep = defend.check_defend(pk)
            self.assertFalse(rep["ok"])
            self.assertTrue(any("verdict inflation" in p for p in rep["problems"]))
            self.assertTrue(any("stale defend timestamp" in p for p in rep["problems"]))

    def test_verify_require_defend_and_mitigated_ledger_row(self):
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "vr"
            self._make_packet(pk, seal=True)
            v_ok = packet.verify_packet(pk, require_review_only=True, require_verdict="PASS", require_defend=True)
            self.assertTrue(v_ok["ok"], v_ok["problems"])
            self.assertTrue(v_ok["defend_binding"]["ok"])

            # Packet without ATTACK/DEFEND still passes without --require-defend, fails with it
            pk_plain = Path(d) / "plain"
            packet.init_packet(pk_plain, job_id="PLAIN-1")
            review_gate.run_review_gate(
                pk_plain / "METRICS.json", pk_plain / "PREREG.md",
                writer="worker-role", reviewer="independent-auditor", out=pk_plain / "REVIEW.md",
            )
            packet.seal_packet(pk_plain)
            self.assertTrue(packet.verify_packet(pk_plain, require_review_only=True)["ok"])
            v_fail = packet.verify_packet(pk_plain, require_review_only=True, require_defend=True)
            self.assertFalse(v_fail["ok"])
            self.assertFalse(v_fail["defend_binding"]["ok"])

            # MITIGATED ledger row appends and verifies cleanly
            lp = Path(d) / "LANE-LEDGER.md"
            ledger.append_row(lp, job_id="EVAL-42-ATTACK", owner="attacker-agent", status="PASS", notes="findings=1")
            ledger.append_row(lp, job_id="EVAL-42-DEFEND", owner="defender-agent", status="MITIGATED", notes="all closed")
            lrep = ledger.verify_ledger(lp)
            self.assertTrue(lrep["ok"], lrep["problems"])
            self.assertEqual(lrep["rows"], 2)



class TestV050SynthesisAndOperatorTools(unittest.TestCase):
    def setUp(self):
        self.repo = Path(__file__).resolve().parent.parent
        self.ex_synth = self.repo / "examples" / "attack-defend-synthesis"

    def test_v050_schemas_draft2020_and_closed(self):
        for name in ("uncertainty-probes.schema.json", "synthesizer.schema.json"):
            p = self.repo / "schemas" / name
            self.assertTrue(p.is_file(), f"missing schema {p}")
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertIn("2020-12", data.get("$schema", ""))
            self.assertIs(data.get("additionalProperties"), False)

    def test_example_attack_defend_synthesis_passes(self):
        from sealed_ops import synthesis

        rep = synthesis.check_synthesis(self.ex_synth)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["verdict"], "UPHOLD")
        self.assertEqual(rep["probes_verdict"], "RESISTED_BOTH")
        self.assertEqual(rep["retries_count"], 1)

        vrep = packet.verify_packet(
            self.ex_synth,
            require_review_only=True,
            require_verdict="PASS",
            require_defend=True,
            require_synthesis=True,
        )
        self.assertTrue(vrep["ok"], vrep["problems"])
        self.assertTrue(vrep["synthesis_binding"]["ok"])

    def test_synthesis_negative_cases(self):
        import shutil
        from sealed_ops import synthesis

        with tempfile.TemporaryDirectory() as d:
            d = Path(d)

            # 1. Missing strengthen probe
            pk1 = d / "no-strengthen"
            shutil.copytree(self.ex_synth, pk1)
            ptxt = (pk1 / "UNCERTAINTY_PROBES.md").read_text(encoding="utf-8")
            ptxt = ptxt.replace('"framing": "strengthen"', '"framing": "weaken"')
            (pk1 / "UNCERTAINTY_PROBES.md").write_text(ptxt, encoding="utf-8", newline="\n")
            rep1 = synthesis.check_synthesis(pk1)
            self.assertFalse(rep1["ok"])
            self.assertTrue(any("strengthen" in p for p in rep1["problems"]))

            # 2. Synthesizer == worker, reviewer collision, and reviewer_distinct_required=false
            pk2 = d / "id-collision"
            shutil.copytree(self.ex_synth, pk2)
            stxt = (pk2 / "SYNTHESIZER.md").read_text(encoding="utf-8")
            (pk2 / "SYNTHESIZER.md").write_text(
                stxt.replace('"synthesizer": "synthesizer-agent"', '"synthesizer": "worker-agent"'),
                encoding="utf-8", newline="\n",
            )
            rep2 = synthesis.check_synthesis(pk2)
            self.assertFalse(rep2["ok"])
            self.assertFalse(rep2["identities"]["distinct"])

            # Reviewer collision fails by default, passes when reviewer_distinct_required=false
            (pk2 / "SYNTHESIZER.md").write_text(
                stxt.replace('"synthesizer": "synthesizer-agent"', '"synthesizer": "reviewer-agent"'),
                encoding="utf-8", newline="\n",
            )
            rep2b = synthesis.check_synthesis(pk2)
            self.assertFalse(rep2b["ok"])
            (pk2 / "SYNTHESIZER.md").write_text(
                stxt.replace('"synthesizer": "synthesizer-agent"', '"synthesizer": "reviewer-agent"')
                    .replace('"reviewer_distinct_required": true', '"reviewer_distinct_required": false'),
                encoding="utf-8", newline="\n",
            )
            rep2c = synthesis.check_synthesis(pk2)
            self.assertTrue(rep2c["ok"], rep2c["problems"])

            # 3. Truncation with OK / scored verdict + exhausted retry + pending leg marked keep
            pk3 = d / "trunc-and-legs"
            shutil.copytree(self.ex_synth, pk3)
            stxt3 = (pk3 / "SYNTHESIZER.md").read_text(encoding="utf-8")
            stxt3 = stxt3.replace('"finish_reason": "stop"', '"finish_reason": "length"')
            stxt3 = stxt3.replace('"action": "retry-higher-budget"', '"action": "exhausted"')
            stxt3 = stxt3.replace('"keep_drop": "unscored"', '"keep_drop": "keep"')
            (pk3 / "SYNTHESIZER.md").write_text(stxt3, encoding="utf-8", newline="\n")
            rep3 = synthesis.check_synthesis(pk3)
            self.assertFalse(rep3["ok"])
            self.assertTrue(any("INFRA_TRUNCATION" in p for p in rep3["problems"]))
            self.assertTrue(any("exhausted" in p for p in rep3["problems"]))
            self.assertTrue(any("pending" in p for p in rep3["problems"]))

            # 4. Duplicate JSON key raises SynthesisParseError (exit 2)
            pk4 = d / "dup-key"
            shutil.copytree(self.ex_synth, pk4)
            (pk4 / "SYNTHESIZER.md").write_text(
                '# S\n\n```json-synthesizer\n{"verdict":"UPHOLD","verdict":"FAIL"}\n```\n',
                encoding="utf-8", newline="\n",
            )
            with self.assertRaises(synthesis.SynthesisParseError):
                synthesis.check_synthesis(pk4)

            # 5. CR bytes raises SynthesisParseError (exit 2)
            pk5 = d / "cr-bytes"
            shutil.copytree(self.ex_synth, pk5)
            (pk5 / "SYNTHESIZER.md").write_bytes((pk5 / "SYNTHESIZER.md").read_bytes().replace(b"\n", b"\r\n"))
            with self.assertRaises(synthesis.SynthesisParseError):
                synthesis.check_synthesis(pk5)

            # 6. Path traversal / self-citation in probes evidence
            pk6 = d / "trav"
            shutil.copytree(self.ex_synth, pk6)
            ptxt6 = (pk6 / "UNCERTAINTY_PROBES.md").read_text(encoding="utf-8")
            ptxt6 = ptxt6.replace("evidence/a1-retest.log", "../escape.log").replace("evidence/a2-retest.log", "ATTACK.md")
            (pk6 / "UNCERTAINTY_PROBES.md").write_text(ptxt6, encoding="utf-8", newline="\n")
            rep6 = synthesis.check_synthesis(pk6)
            self.assertFalse(rep6["ok"])
            self.assertTrue(any("traversal" in p for p in rep6["problems"]))
            self.assertTrue(any("self-citation" in p for p in rep6["problems"]))

    def test_init_role_scaffolds(self):
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "role-pkt"
            res = packet.init_packet(pk, job_id="R-1", role="reviewer")
            self.assertEqual(res["role"], "reviewer")
            self.assertIn("ROLE.md", res["created"])
            role_txt = (pk / "ROLE.md").read_text(encoding="utf-8")
            self.assertIn("# ROLE: reviewer (R-1)", role_txt)
            self.assertIn("## May write", role_txt)
            self.assertIn("## Must never touch", role_txt)
            with self.assertRaises(ValueError):
                packet.init_packet(Path(d) / "bad-role", job_id="R-2", role="invalid-role")

    def test_lint_packet_findings_and_ignore(self):
        from sealed_ops import ops_tools

        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "lint-pkt"
            packet.init_packet(pk, job_id="L-1")
            clean = ops_tools.lint_packet(pk)
            self.assertTrue(clean["ok"], clean["findings"])

            # Add findings: private IP, home path, token prefix, lint-ignore line, oversized file, CR bytes
            (pk / "notes.txt").write_text(
                "host=10.20.30.40\n"
                "path=/home/operator/work\n"
                "tok=ghp_1234567890abcdefghij1234567890\n"
                "ignored=10.0.0.1 # sealed-ops: lint-ignore\n",
                encoding="utf-8", newline="\n",
            )
            (pk / "big.bin").write_bytes(b"\x00" * 2048)
            (pk / "crlf.txt").write_bytes(b"hello\r\nworld\r\n")

            rep = ops_tools.lint_packet(pk, max_bytes=1024)
            self.assertFalse(rep["ok"])
            rules = {f["rule"] for f in rep["findings"]}
            self.assertIn("private-ip", rules)
            self.assertIn("home-path", rules)
            self.assertIn("secret", rules)
            self.assertIn("max-bytes", rules)
            self.assertIn("cr-bytes", rules)
            # Ignored line (line 4) must not produce a finding
            self.assertFalse(any(f["file"] == "notes.txt" and f["line"] == 4 for f in rep["findings"]))

    def test_next_status_and_report(self):
        from sealed_ops import ops_tools

        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            pk = d / "packets" / "JOB-9"
            packet.init_packet(pk, job_id="JOB-9", writer="worker-agent", reviewer="reviewer-agent")

            n1 = ops_tools.next_step(pk)
            self.assertEqual(n1["stage"], "preregistered")
            self.assertIn("review-gate", n1["command"])

            review_gate.run_review_gate(
                pk / "METRICS.json", pk / "PREREG.md",
                writer="worker-agent", reviewer="reviewer-agent", out=pk / "REVIEW.md",
            )
            n2 = ops_tools.next_step(pk)
            self.assertEqual(n2["stage"], "reviewed")
            self.assertIn("seal", n2["command"])

            packet.seal_packet(pk)
            n3 = ops_tools.next_step(pk)
            self.assertEqual(n3["stage"], "verified")
            self.assertIn("ledger-append", n3["command"])

            lp = d / "LANE-LEDGER.md"
            ledger.prereg_commit(pk / "PREREG.md", lp, job_id="JOB-9-PREREG", owner="worker-agent", timestamp="2026-12-27T10:00:00Z")
            ledger.append_row(lp, job_id="JOB-9-REVIEW", owner="reviewer-agent", status="FAIL", notes="fix metric", timestamp="2026-12-27T10:15:00Z")
            ledger.append_row(lp, job_id="JOB-9-CLOSE", owner="human-approver", status="PASS", notes="verified", timestamp="2026-12-27T10:45:00Z")

            st = ops_tools.fleet_status(d / "packets", ledger_path=lp)
            self.assertTrue(st["ok"], st)
            self.assertEqual(st["summary"]["total"], 1)
            self.assertEqual(st["packets"][0]["stage"], "verified")
            self.assertTrue(st["ledger"]["ok"])
            self.assertIn("JOB-9", ops_tools.format_status_md(st))

            rep = ops_tools.ledger_report(lp, packets_root=d / "packets")
            self.assertEqual(rep["rows_total"], 3)
            self.assertEqual(rep["first_pass_gate_rate"], 0.0)
            self.assertEqual(rep["review_rejection_rate"], 0.5)
            self.assertEqual(rep["median_prereg_to_close_seconds"], 2700)
            self.assertEqual(rep["reopen_count"], 1)
            self.assertIsNone(rep["reviewer_catch_rate"])
            self.assertIn("effectiveness report", ops_tools.format_report_md(rep))

            # --since filtering
            rep_since = ops_tools.ledger_report(lp, since="2026-12-27T10:20:00Z")
            self.assertEqual(rep_since["rows_total"], 1)
            self.assertIsNone(rep_since["median_prereg_to_close_seconds"])


if __name__ == "__main__":
    unittest.main()
