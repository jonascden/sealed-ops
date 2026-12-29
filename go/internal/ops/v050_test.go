package ops

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSynthesisExamplePasses(t *testing.T) {
	ex := filepath.Join("..", "..", "..", "examples", "attack-defend-synthesis")
	rep, err := CheckSynthesis(SynthesisOptions{PacketDir: ex})
	if err != nil {
		t.Fatalf("CheckSynthesis error: %v", err)
	}
	if !rep.Ok {
		t.Fatalf("expected ok, got problems: %v", rep.Problems)
	}
	if rep.Verdict != "UPHOLD" || rep.ProbesVerdict != "RESISTED_BOTH" {
		t.Fatalf("unexpected verdicts: synth=%s probes=%s", rep.Verdict, rep.ProbesVerdict)
	}
	vrep, err := VerifyPacketWithOptions(ex, VerifyOptions{
		RequireReviewOnly: true,
		RequireVerdict:    "PASS",
		RequireDefend:     true,
		RequireSynthesis:  true,
	})
	if err != nil {
		t.Fatalf("VerifyPacketWithOptions error: %v", err)
	}
	if !vrep.OK {
		t.Fatalf("expected verify ok, got problems: %v", vrep.Problems)
	}
}

func TestInitRoleLintNextStatusReport(t *testing.T) {
	tmp := t.TempDir()
	pk := filepath.Join(tmp, "packets", "JOB-5")
	res, err := InitPacketWithRole(pk, "JOB-5", "worker-agent", "reviewer-agent", "worker", false)
	if err != nil {
		t.Fatalf("InitPacketWithRole error: %v", err)
	}
	if res.Role != "worker" {
		t.Fatalf("expected role worker, got %q", res.Role)
	}
	if _, err := os.Stat(filepath.Join(pk, "ROLE.md")); err != nil {
		t.Fatalf("expected ROLE.md: %v", err)
	}

	// Lint clean
	lrep, err := LintPacket(pk, DefaultMaxBytes)
	if err != nil || !lrep.Ok {
		t.Fatalf("expected clean lint, got err=%v findings=%v", err, lrep)
	}

	// Lint catches private IP + home path + respects lint-ignore
	if err := os.WriteFile(filepath.Join(pk, "leak.txt"), []byte("host=10.0.1.2\nhome=/Users/alice/key\nok=10.0.0.1 # sealed-ops: lint-ignore\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lrep2, err := LintPacket(pk, DefaultMaxBytes)
	if err != nil || lrep2.Ok || len(lrep2.Findings) != 2 {
		t.Fatalf("expected 2 lint findings, got err=%v findings=%v", err, lrep2)
	}
	_ = os.Remove(filepath.Join(pk, "leak.txt"))

	// Next step -> review-gate
	nxt, err := NextStep(pk)
	if err != nil || nxt.Stage != "preregistered" {
		t.Fatalf("unexpected next step: err=%v nxt=%+v", err, nxt)
	}

	// Status + LedgerReport
	led := filepath.Join(tmp, "LANE-LEDGER.md")
	if _, err := PreregCommit(filepath.Join(pk, "PREREG.md"), led, "JOB-5-PREREG", "worker-agent", "", "-", "2026-12-27T10:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendRow(led, "JOB-5-CLOSE", "human-approver", "PASS", "verified", "2026-12-27T10:20:00Z", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	st, err := FleetStatus(filepath.Join(tmp, "packets"), led)
	if err != nil || st.Summary.Total != 1 || st.Ledger == nil || !st.Ledger.Ok {
		t.Fatalf("unexpected status: err=%v st=%+v", err, st)
	}
	rrep, err := LedgerReport(led, "", filepath.Join(tmp, "packets"))
	if err != nil || rrep.RowsTotal != 2 || rrep.MedianPreregToCloseSeconds == nil || *rrep.MedianPreregToCloseSeconds != 1200 {
		t.Fatalf("unexpected report: err=%v rep=%+v", err, rrep)
	}
}
