package ops

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeTestPacket(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "pkt")
	if _, err := InitPacket(dir, "JOB-TEST", "writer-a", "auditor-b", false); err != nil {
		t.Fatalf("InitPacket: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "REVIEW.md"), []byte(ReviewOnlyHeader+"\n\nVERDICT: PASS\n"), 0o644); err != nil {
		t.Fatalf("write REVIEW.md: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "output"), 0o755); err != nil {
		t.Fatalf("mkdir output: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "output", "data.csv"), []byte("a,b\n1,2\n"), 0o644); err != nil {
		t.Fatalf("write data.csv: %v", err)
	}
	return dir
}

func TestInitRefusesOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "pkt")
	if _, err := InitPacket(dir, "J1", "", "", false); err != nil {
		t.Fatalf("first init failed: %v", err)
	}
	if _, err := InitPacket(dir, "J1", "", "", false); err == nil {
		t.Fatalf("expected second init without force to fail")
	}
	if _, err := InitPacket(dir, "J1", "", "", true); err != nil {
		t.Fatalf("init with force failed: %v", err)
	}
}

func TestSealAndVerifySHA256AndMD5(t *testing.T) {
	pk := makeTestPacket(t)
	res, err := SealPacket(pk, "sha256", false, false)
	if err != nil {
		t.Fatalf("SealPacket sha256: %v", err)
	}
	if res.Manifest != "SHA256SUMS" || res.Files != 6 {
		t.Fatalf("unexpected seal result: %+v", res)
	}
	rep, err := VerifyPacket(pk, "sha256", true, "", nil)
	if err != nil || !rep.OK || rep.Checksums != "6/6" {
		t.Fatalf("VerifyPacket sha256 failed: %+v, err=%v", rep, err)
	}

	pk2 := makeTestPacket(t)
	res2, err := SealPacket(pk2, "md5", false, false)
	if err != nil || res2.Manifest != "MD5SUMS" {
		t.Fatalf("SealPacket md5 failed: %+v, err=%v", res2, err)
	}
	rep2, err := VerifyPacket(pk2, "md5", true, "", nil)
	if err != nil || !rep2.OK || rep2.Checksums != "6/6" {
		t.Fatalf("VerifyPacket md5 failed: %+v, err=%v", rep2, err)
	}
}

func TestSealCRLFHintAndNormalizeLF(t *testing.T) {
	pk := makeTestPacket(t)
	resPath := filepath.Join(pk, "RESULT.md")
	if err := os.WriteFile(resPath, []byte(ReviewOnlyHeader+"\r\n\r\n# Result\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := SealPacket(pk, "sha256", false, false)
	if err == nil || !strings.Contains(err.Error(), "--normalize-lf") {
		t.Fatalf("expected CRLF hint error, got: %v", err)
	}
	res, err := SealPacket(pk, "sha256", true, false)
	if err != nil {
		t.Fatalf("SealPacket --normalize-lf failed: %v", err)
	}
	if len(res.NormalizedFiles) != 1 || res.NormalizedFiles[0] != "RESULT.md" {
		t.Fatalf("unexpected normalized files: %v", res.NormalizedFiles)
	}
	rep, err := VerifyPacket(pk, "sha256", true, "", nil)
	if err != nil || !rep.OK || rep.CRBytes != 0 {
		t.Fatalf("verify after normalize failed: %+v", rep)
	}
}

func TestVerifyUnlistedMissingStrayExtAndPinned(t *testing.T) {
	pk := makeTestPacket(t)
	src := filepath.Join(t.TempDir(), "input.csv")
	_ = os.WriteFile(src, []byte("x\n1\n"), 0o644)
	h, _ := HashFile(src, "sha256")
	pinnedJSON, _ := json.Marshal(map[string]string{src: h})

	if _, err := SealPacket(pk, "sha256", false, false); err != nil {
		t.Fatal(err)
	}
	rep, _ := VerifyPacket(pk, "sha256", true, string(pinnedJSON), []string{".bin=0"})
	if !rep.OK {
		t.Fatalf("expected clean verify, got %v", rep.Problems)
	}

	_ = os.WriteFile(src, []byte("x\n2\n"), 0o644)
	rep, _ = VerifyPacket(pk, "sha256", true, string(pinnedJSON), nil)
	if rep.OK || len(rep.PinnedInputs) != 1 || rep.PinnedInputs[0].Status != "MUTATED" {
		t.Fatalf("expected pinned mutation, got %+v", rep)
	}

	_ = os.WriteFile(filepath.Join(pk, "extra.txt"), []byte("x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(pk, ".DS_Store"), []byte{0}, 0o644)
	_ = os.Remove(filepath.Join(pk, "output", "data.csv"))
	rep, _ = VerifyPacket(pk, "sha256", false, "", nil)
	if rep.OK || len(rep.Unlisted) != 2 || len(rep.Stray) != 1 || len(rep.Missing) != 1 {
		t.Fatalf("unexpected verify report: %+v", rep)
	}
}

func TestLedgerAppendVerifyAndRulings(t *testing.T) {
	dir := t.TempDir()
	lp := filepath.Join(dir, "LANE-LEDGER.md")

	if _, err := AppendRow(lp, "JOB-1", "planner", "IN_PROGRESS", "v1.2.3.4 and 10.0.19045.0 allowed", "2026-10-01T00:00:00Z", nil, nil, false); err != nil {
		t.Fatalf("expected 4-part version strings to be allowed, got: %v", err)
	}
	if _, err := AppendRow(lp, "JOB-1", "planner", "OPEN", "-", "", nil, nil, false); err == nil {
		t.Fatalf("expected duplicate JOB-1 refusal")
	}
	if _, err := AppendRow(lp, "JOB-IP", "planner", "OPEN", "host 10.0.0.5", "", nil, nil, false); err == nil {
		t.Fatalf("expected private IPv4 refusal")
	}
	if _, err := AppendRow(lp, "JOB-PUB", "planner", "OPEN", "dns 8.8.8.8", "", nil, nil, true); err == nil {
		t.Fatalf("expected --forbid-ips refusal")
	}
	if _, err := AppendRow(lp, "JOB-1-CLOSEOUT", "planner", "CLOSED", "-", "", []string{"JOB-1-AUDIT"}, nil, false); err == nil {
		t.Fatalf("expected close-out gate refusal")
	}
	if _, err := AppendRow(lp, "JOB-1-AUDIT", "auditor", "PASS", "verified", "2026-10-01T01:00:00Z", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendRow(lp, "JOB-1-CLOSEOUT", "planner", "CLOSED", "done", "2026-10-01T02:00:00Z", []string{"JOB-1-AUDIT"}, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendRow(lp, "RULING-001", "founder", "RULING", "Human approval required", "2026-10-01T03:00:00Z", nil, nil, false); err != nil {
		t.Fatal(err)
	}

	vrep := VerifyLedger(lp)
	if !vrep.OK || vrep.Rows != 4 {
		t.Fatalf("VerifyLedger failed: %+v", vrep)
	}

	qpath := filepath.Join(dir, "queue.json")
	_ = os.WriteFile(qpath, []byte("{\"items\":[{\"job_id\":\"JOB-1\",\"status\":\"IN_PROGRESS\",\"updated\":\"2026-10-01T00:00:00Z\"},{\"job_id\":\"JOB-2\",\"status\":\"QUEUED\",\"updated\":\"2026-01-01T00:00:00Z\"}]}"), 0o644)
	rres, err := BuildRulingsIndex(lp, filepath.Join(dir, "RULINGS-INDEX.md"), qpath, 7, time.Date(2026, 10, 6, 0, 0, 0, 0, time.UTC))
	if err != nil || rres.Rulings != 1 || rres.Active != 1 || rres.QueueAudit.Clean {
		t.Fatalf("unexpected rulings index: %+v, err=%v", rres, err)
	}

	f, _ := os.OpenFile(lp, os.O_WRONLY|os.O_APPEND, 0o644)
	_, _ = f.WriteString("corrupted line without pipes\n")
	_ = f.Close()
	vrep2 := VerifyLedger(lp)
	if vrep2.OK {
		t.Fatalf("expected VerifyLedger to reject malformed line")
	}
}

func TestReviewGateRoundingAndSelfReview(t *testing.T) {
	dir := t.TempDir()
	gatesPath := filepath.Join(dir, "gates.json")
	_ = os.WriteFile(gatesPath, []byte("{\"gates\":[{\"id\":\"G1\",\"metric\":\"ratio\",\"op\":\"<=\",\"limit\":1.0}]}"), 0o644)
	metricsPath := filepath.Join(dir, "METRICS.json")
	_ = os.WriteFile(metricsPath, []byte("{\"ratio\":1.0001}"), 0o644)

	if _, err := RunReviewGate(ReviewGateOptions{
		MetricsPath: metricsPath, GatesPath: gatesPath, Writer: "W", Reviewer: "w",
	}); err == nil {
		t.Fatalf("expected self-review rejection")
	}

	res, err := RunReviewGate(ReviewGateOptions{
		MetricsPath: metricsPath, GatesPath: gatesPath,
		Writer: "writer-a", Reviewer: "auditor-b",
		WriterVerdict: "PASS", ReviewerVerdict: "PASS",
	})
	if err != nil {
		t.Fatalf("RunReviewGate: %v", err)
	}
	if res.Verdict != "FAIL" || !res.Gates[0].RoundingMasked || *res.Gates[0].Margin != "-0.0001" {
		t.Fatalf("unexpected rounding result: %+v", res)
	}
}

func TestCLILockCooldownUsageCapAndStripKeys(t *testing.T) {
	dir := t.TempDir()
	u85 := 85.0
	s, err := RunLocked(CLILockOptions{
		Command: []string{"true"}, Provider: "p1", LockDir: dir, UsagePct: &u85, MaxUsagePct: 80,
	})
	if err != nil || s.ExitCode != ExitUsageCap {
		t.Fatalf("expected usage cap 75, got %+v, err=%v", s, err)
	}

	s1, err := RunLocked(CLILockOptions{
		Command: []string{"sh", "-c", "exit 0"}, Provider: "p2", LockDir: dir, CooldownMin: 60, MaxUsagePct: 80,
	})
	if err != nil || s1.ExitCode != 0 {
		t.Fatalf("expected first call 0, got %+v, err=%v", s1, err)
	}
	s2, err := RunLocked(CLILockOptions{
		Command: []string{"sh", "-c", "exit 0"}, Provider: "p2", LockDir: dir, CooldownMin: 60, MaxUsagePct: 80,
	})
	if err != nil || s2.ExitCode != ExitCooldown {
		t.Fatalf("expected cooldown 76, got %+v, err=%v", s2, err)
	}

	t.Setenv("OPENAI_API_KEY", "placeholder")
	outFile := filepath.Join(dir, "env.txt")
	s3, err := RunLocked(CLILockOptions{
		Command: []string{"sh", "-c", "printf '%s' \"$OPENAI_API_KEY\" > " + outFile},
		Provider: "p3", LockDir: dir, MaxUsagePct: 80, StripAPIKeys: true,
	})
	if err != nil || s3.ExitCode != 0 {
		t.Fatalf("strip keys run failed: %+v, err=%v", s3, err)
	}
	data, _ := os.ReadFile(outFile)
	if string(data) != "" {
		t.Fatalf("expected OPENAI_API_KEY stripped, got %q", string(data))
	}
}


func TestLedgerHashChainTamperAndExpectedHead(t *testing.T) {
	dir := t.TempDir()
	lp := filepath.Join(dir, "LANE-LEDGER.md")
	r1, err := AppendRow(lp, "JOB-1", "planner", "OPEN", "-", "2026-10-01T10:00:00Z", nil, nil, false)
	if err != nil {
		t.Fatalf("r1: %v", err)
	}
	r2, err := AppendRow(lp, "JOB-2", "worker", "PASS", "-", "2026-10-01T11:00:00Z", nil, nil, false)
	if err != nil {
		t.Fatalf("r2: %v", err)
	}
	if r1.PrevSHA256 != GenesisHash || r2.PrevSHA256 != r1.RowSHA256 {
		t.Fatalf("chain links wrong: r1=%+v r2=%+v", r1, r2)
	}
	if rep := VerifyLedgerWithHead(lp, r2.RowSHA256); !rep.OK {
		t.Fatalf("expected clean chain verify, got %v", rep.Problems)
	}
	if rep := VerifyLedgerWithHead(lp, strings.Repeat("a", 64)); rep.OK {
		t.Fatalf("expected mismatch for wrong expected-head")
	}

	raw, _ := os.ReadFile(lp)
	tampered := strings.Replace(string(raw), "| - |", "| edited |", 1)
	_ = os.WriteFile(lp, []byte(tampered), 0o644)
	if rep := VerifyLedger(lp); rep.OK {
		t.Fatalf("expected tampered ledger to fail VerifyLedger")
	}
}

func TestPreregHashBoundVerifyAndSSHAttestation(t *testing.T) {
	dir := t.TempDir()
	pk := filepath.Join(dir, "pkt")
	lp := filepath.Join(dir, "LANE-LEDGER.md")
	if _, err := InitPacket(pk, "GO-V3", "worker-a", "auditor-b", false); err != nil {
		t.Fatalf("InitPacket: %v", err)
	}
	pr, err := PreregCommit(filepath.Join(pk, "PREREG.md"), lp, "GO-V3-PREREG", "planner", "", "-", "2026-10-01T10:00:00Z")
	if err != nil {
		t.Fatalf("PreregCommit: %v", err)
	}
	if rep := VerifyLedgerWithHead(lp, pr.RowSHA256); !rep.OK {
		t.Fatalf("prereg ledger verify failed: %v", rep.Problems)
	}
	rg, err := RunReviewGate(ReviewGateOptions{
		MetricsPath: filepath.Join(pk, "METRICS.json"),
		GatesPath:   filepath.Join(pk, "PREREG.md"),
		Writer:      "worker-a", Reviewer: "auditor-b",
		WriterVerdict: "PASS", ReviewerVerdict: "PASS",
		OutPath: filepath.Join(pk, "REVIEW.md"),
	})
	if err != nil || rg.Verdict != "PASS" || rg.MetricsSHA256 == "" || rg.PreregSHA256 == nil {
		t.Fatalf("RunReviewGate failed: %+v err=%v", rg, err)
	}
	if _, err := SealPacket(pk, "sha256", false, false); err != nil {
		t.Fatalf("SealPacket: %v", err)
	}
	vrep, err := VerifyPacketWithOptions(pk, VerifyOptions{
		Algo: "sha256", RequireReviewOnly: true, RequireVerdict: "PASS",
	})
	if err != nil || !vrep.OK {
		t.Fatalf("VerifyPacketWithOptions failed: %+v err=%v", vrep, err)
	}

	// Huge decimal guard
	hugeM := filepath.Join(dir, "huge.json")
	hugeG := filepath.Join(dir, "huge-gates.json")
	_ = os.WriteFile(hugeM, []byte("{\"huge\": 1e30}\n"), 0o644)
	_ = os.WriteFile(hugeG, []byte("{\"gates\": [{\"id\": \"G1\", \"metric\": \"huge\", \"op\": \"<=\", \"limit\": \"1e29\"}]}\n"), 0o644)
	hres, err := RunReviewGate(ReviewGateOptions{MetricsPath: hugeM, GatesPath: hugeG, Writer: "w", Reviewer: "r"})
	if err != nil || hres.Verdict != "FAIL" {
		t.Fatalf("huge decimal gate failed: %+v err=%v", hres, err)
	}

	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	keyPath := filepath.Join(dir, "id_ed25519")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keyPath).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, string(out))
	}
	pub, _ := os.ReadFile(keyPath + ".pub")
	allowed := filepath.Join(dir, "allowed_signers")
	_ = os.WriteFile(allowed, []byte("auditor@example.com "+strings.TrimSpace(string(pub))+"\n"), 0o644)

	att, err := CreateAttestation(AttestOptions{PacketDir: pk, SignKey: keyPath})
	if err != nil || !att.Signed {
		t.Fatalf("CreateAttestation: %+v err=%v", att, err)
	}
	vatt, err := VerifyPacketWithOptions(pk, VerifyOptions{
		Algo: "sha256", RequireReviewOnly: true, RequireVerdict: "PASS",
		RequireSigner: "auditor@example.com", AllowedSigners: allowed,
	})
	if err != nil || !vatt.OK || vatt.Attestation == nil || !vatt.Attestation.SignatureOK {
		t.Fatalf("VerifyPacketWithOptions with signer failed: %+v err=%v", vatt, err)
	}
}
