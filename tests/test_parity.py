"""Cross-implementation parity tests between the Go CLI and Python reference CLI."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "src"
GO_DIR = REPO / "go"


@unittest.skipUnless(shutil.which("go"), "go toolchain not installed")
class GoPythonParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.go_bin = Path(cls.tmp.name) / ("sealed-ops.exe" if os.name == "nt" else "sealed-ops")
        p = subprocess.run(
            ["go", "build", "-o", str(cls.go_bin), "./cmd/sealed-ops"],
            cwd=str(GO_DIR),
            capture_output=True,
            text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"failed to build Go binary: {p.stderr}")
        cls.py_env = dict(os.environ, PYTHONPATH=str(SRC))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_go(self, *args):
        return subprocess.run([str(self.go_bin), *args], capture_output=True, text=True)

    def run_py(self, *args):
        return subprocess.run([sys.executable, "-m", "sealed_ops", *args], env=self.py_env, capture_output=True, text=True)

    def test_go_sealed_packet_verifies_in_python(self):
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "go-pkt"
            self.assertEqual(self.run_go("init", str(pk), "--job-id", "PARITY-GO").returncode, 0)
            rg = self.run_go(
                "review-gate", "--metrics", str(pk / "METRICS.json"), "--gates", str(pk / "PREREG.md"),
                "--writer", "worker", "--reviewer", "auditor", "--out", str(pk / "REVIEW.md"), "--json",
            )
            self.assertEqual(rg.returncode, 0, rg.stderr)
            se = self.run_go("seal", str(pk), "--json")
            self.assertEqual(se.returncode, 0, se.stderr)

            # Verify in Python.
            vp = self.run_py("verify", str(pk), "--require-review-only", "--json")
            self.assertEqual(vp.returncode, 0, vp.stdout + vp.stderr)
            rep = json.loads(vp.stdout)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["checksums"], "5/5")
            self.assertEqual(rep["manifest"], "SHA256SUMS")

    def test_python_sealed_packet_verifies_in_go(self):
        with tempfile.TemporaryDirectory() as d:
            pk = Path(d) / "py-pkt"
            self.assertEqual(self.run_py("init", str(pk), "--job-id", "PARITY-PY").returncode, 0)
            rg = self.run_py(
                "review-gate", "--metrics", str(pk / "METRICS.json"), "--gates", str(pk / "PREREG.md"),
                "--writer", "worker", "--reviewer", "auditor", "--out", str(pk / "REVIEW.md"), "--json",
            )
            self.assertEqual(rg.returncode, 0, rg.stderr)
            se = self.run_py("seal", str(pk), "--json")
            self.assertEqual(se.returncode, 0, se.stderr)

            # Verify in Go.
            vg = self.run_go("verify", str(pk), "--require-review-only", "--json")
            self.assertEqual(vg.returncode, 0, vg.stdout + vg.stderr)
            rep = json.loads(vg.stdout)
            self.assertTrue(rep["ok"])
            self.assertEqual(rep["checksums"], "5/5")
            self.assertEqual(rep["manifest"], "SHA256SUMS")

    def test_ledger_cross_verification(self):
        with tempfile.TemporaryDirectory() as d:
            lp = Path(d) / "LANE-LEDGER.md"
            a1 = self.run_go("ledger-append", str(lp), "--job-id", "JOB-1", "--owner", "go-worker", "--status", "IN_PROGRESS", "--json")
            self.assertEqual(a1.returncode, 0, a1.stderr)
            a2 = self.run_py("ledger-append", str(lp), "--job-id", "JOB-1-AUDIT", "--owner", "py-auditor", "--status", "PASS", "--json")
            self.assertEqual(a2.returncode, 0, a2.stderr)
            a3 = self.run_go("ledger-append", str(lp), "--job-id", "JOB-1-CLOSEOUT", "--owner", "go-planner", "--status", "CLOSED",
                             "--requires-logged", "JOB-1-AUDIT", "--json")
            self.assertEqual(a3.returncode, 0, a3.stderr)

            vp = self.run_py("ledger-verify", str(lp), "--json")
            vg = self.run_go("ledger-verify", str(lp), "--json")
            self.assertEqual(vp.returncode, 0, vp.stdout)
            self.assertEqual(vg.returncode, 0, vg.stdout)
            rp, rg = json.loads(vp.stdout), json.loads(vg.stdout)
            self.assertTrue(rp["ok"] and rg["ok"])
            self.assertEqual(rp["rows"], 3)
            self.assertEqual(rg["rows"], 3)
            self.assertEqual(rp["ledger_sha256"], rg["ledger_sha256"])
            self.assertEqual(rp["head_sha256"], rg["head_sha256"])
            self.assertIsNotNone(rp["head_sha256"])
            vp_head = self.run_py("ledger-verify", str(lp), "--expected-head", rp["head_sha256"], "--json")
            vg_head = self.run_go("ledger-verify", str(lp), "--expected-head", rg["head_sha256"], "--json")
            self.assertEqual(vp_head.returncode, 0, vp_head.stdout)
            self.assertEqual(vg_head.returncode, 0, vg_head.stdout)

    def test_review_gate_rounding_boundary_parity(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            m = d / "METRICS.json"
            g = d / "gates.json"
            m.write_text('{"ratio": 1.0001}\n', newline="\n")
            g.write_text('{"gates": [{"id": "G1", "metric": "ratio", "op": "<=", "limit": 1.0}]}\n', newline="\n")

            rp = self.run_py("review-gate", "--metrics", str(m), "--gates", str(g),
                             "--writer", "w", "--reviewer", "r",
                             "--writer-verdict", "PASS", "--reviewer-verdict", "PASS", "--json")
            rg = self.run_go("review-gate", "--metrics", str(m), "--gates", str(g),
                             "--writer", "w", "--reviewer", "r",
                             "--writer-verdict", "PASS", "--reviewer-verdict", "PASS", "--json")
            self.assertEqual(rp.returncode, 1)
            self.assertEqual(rg.returncode, 1)
            jp, jg = json.loads(rp.stdout), json.loads(rg.stdout)
            self.assertEqual(jp["verdict"], "FAIL")
            self.assertEqual(jg["verdict"], "FAIL")
            self.assertEqual(jp["gates_passed"], jg["gates_passed"])
            self.assertEqual(jp["gates"][0]["margin"], jg["gates"][0]["margin"])
            self.assertEqual(jp["gates"][0]["rounding_masked"], jg["gates"][0]["rounding_masked"])
            self.assertEqual(jp["gates"][0]["detail"], jg["gates"][0]["detail"])



    @unittest.skipUnless(shutil.which("ssh-keygen"), "ssh-keygen not installed")
    def test_cross_implementation_ssh_attestation_and_verdict_parity(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            key = d / "signer_ed25519"
            gen = subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                capture_output=True, text=True,
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)
            pub = (d / "signer_ed25519.pub").read_text(encoding="utf-8").strip()
            allowed = d / "allowed_signers"
            allowed.write_text(f"reviewer@example.com {pub}\n", encoding="utf-8", newline="\n")

            # 1) Python seals + signs attestation -> Go verifies
            pk_py = d / "py-signed"
            self.assertEqual(self.run_py("init", str(pk_py), "--job-id", "ATT-PY").returncode, 0)
            self.assertEqual(self.run_py(
                "review-gate", "--metrics", str(pk_py / "METRICS.json"), "--gates", str(pk_py / "PREREG.md"),
                "--writer", "w", "--reviewer", "r", "--writer-verdict", "PASS", "--reviewer-verdict", "PASS",
                "--out", str(pk_py / "REVIEW.md"), "--json",
            ).returncode, 0)
            self.assertEqual(self.run_py("seal", str(pk_py), "--json").returncode, 0)
            ap = self.run_py("attest", str(pk_py), "--sign-key", str(key), "--json")
            self.assertEqual(ap.returncode, 0, ap.stdout + ap.stderr)

            vg = self.run_go(
                "verify", str(pk_py), "--require-review-only", "--require-verdict", "PASS",
                "--require-signer", "reviewer@example.com", "--allowed-signers", str(allowed), "--json",
            )
            self.assertEqual(vg.returncode, 0, vg.stdout + vg.stderr)
            jg = json.loads(vg.stdout)
            self.assertTrue(jg["ok"])
            self.assertTrue(jg["attestation"]["signature_ok"])
            self.assertEqual(jg["attestation"]["subjects_verified"], 4)

            # 2) Go seals + signs attestation -> Python verifies
            pk_go = d / "go-signed"
            self.assertEqual(self.run_go("init", str(pk_go), "--job-id", "ATT-GO").returncode, 0)
            self.assertEqual(self.run_go(
                "review-gate", "--metrics", str(pk_go / "METRICS.json"), "--gates", str(pk_go / "PREREG.md"),
                "--writer", "w", "--reviewer", "r", "--writer-verdict", "PASS", "--reviewer-verdict", "PASS",
                "--out", str(pk_go / "REVIEW.md"), "--json",
            ).returncode, 0)
            self.assertEqual(self.run_go("seal", str(pk_go), "--json").returncode, 0)
            ag = self.run_go("attest", str(pk_go), "--sign-key", str(key), "--json")
            self.assertEqual(ag.returncode, 0, ag.stdout + ag.stderr)

            vp = self.run_py(
                "verify", str(pk_go), "--require-review-only", "--require-verdict", "PASS",
                "--require-signer", "reviewer@example.com", "--allowed-signers", str(allowed), "--json",
            )
            self.assertEqual(vp.returncode, 0, vp.stdout + vp.stderr)
            jp = json.loads(vp.stdout)
            self.assertTrue(jp["ok"])
            self.assertTrue(jp["attestation"]["signature_ok"])
            self.assertEqual(jp["attestation"]["subjects_verified"], 4)


    def test_defend_check_and_verify_require_defend_parity(self):
        # 1. Worked example passes identically in Go and Python
        ex = REPO / "examples" / "attack-defend"
        pg = self.run_go("defend-check", str(ex), "--strict", "--json")
        pp = self.run_py("defend-check", str(ex), "--strict", "--json")
        self.assertEqual(pg.returncode, 0, pg.stdout + pg.stderr)
        self.assertEqual(pp.returncode, 0, pp.stdout + pp.stderr)
        self.assertEqual(json.loads(pg.stdout), json.loads(pp.stdout))

        vg = self.run_go("verify", str(ex), "--require-review-only", "--require-verdict", "PASS", "--require-defend", "--json")
        vp = self.run_py("verify", str(ex), "--require-review-only", "--require-verdict", "PASS", "--require-defend", "--json")
        self.assertEqual(vg.returncode, 0, vg.stdout + vg.stderr)
        self.assertEqual(vp.returncode, 0, vp.stdout + vp.stderr)
        self.assertEqual(json.loads(vg.stdout)["defend_binding"], json.loads(vp.stdout)["defend_binding"])

        # 2. Failure scenarios produce identical exit codes and structured JSON fields
        import hashlib
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            # Duplicate JSON key -> exit 2 in both
            pk_dup = d / "dup"
            shutil.copytree(ex, pk_dup)
            (pk_dup / "DEFEND.md").write_text(
                '# D\n\n```json-defend\n{"verdict":"FAIL","verdict":"MITIGATED"}\n```\n',
                encoding="utf-8", newline="\n",
            )
            dg = self.run_go("defend-check", str(pk_dup), "--json")
            dp = self.run_py("defend-check", str(pk_dup), "--json")
            self.assertEqual(dg.returncode, 2)
            self.assertEqual(dp.returncode, 2)

            # Mutated evidence + stale timestamp + identity collision + missing high -> exit 1 & matching JSON
            pk_fail = d / "fail"
            shutil.copytree(ex, pk_fail)
            (pk_fail / "evidence" / "a1-retest.log").write_text("tampered\n", encoding="utf-8", newline="\n")
            atk_text = (pk_fail / "ATTACK.md").read_text(encoding="utf-8")
            atk_text = atk_text.replace('"attacker": "attacker-agent"', '"attacker": "worker-agent"')
            atk_text = atk_text.replace("2026-12-26T18:00:00Z", "2026-12-26T19:00:00Z")
            (pk_fail / "ATTACK.md").write_text(atk_text, encoding="utf-8", newline="\n")
            fg = self.run_go("defend-check", str(pk_fail), "--json")
            fp = self.run_py("defend-check", str(pk_fail), "--json")
            self.assertEqual(fg.returncode, 1)
            self.assertEqual(fp.returncode, 1)
            jg, jp = json.loads(fg.stdout), json.loads(fp.stdout)
            for key in ("ok", "verdict", "identities", "hashes_checked", "findings", "evidence_checked"):
                self.assertEqual(jg[key], jp[key], f"mismatch on key {key}: go={jg[key]} py={jp[key]}")


if __name__ == "__main__":
    unittest.main()
