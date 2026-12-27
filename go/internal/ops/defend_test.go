package ops

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sha256Bytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type adSpec struct {
	findings     []map[string]any
	dispositions []map[string]any
	verdict      string
	worker       string
	attacker     string
	defender     string
	attackTS     string
	defendTS     string
	evBindings   map[string]string
	useJSON      bool
	seal         bool
}

func makeADPacket(t *testing.T, dir string, sp adSpec) (string, string, string) {
	t.Helper()
	if sp.worker == "" {
		sp.worker = "worker-agent"
	}
	if sp.attacker == "" {
		sp.attacker = "attacker-agent"
	}
	if sp.defender == "" {
		sp.defender = "defender-agent"
	}
	if sp.verdict == "" {
		sp.verdict = "MITIGATED"
	}
	if sp.attackTS == "" {
		sp.attackTS = "2026-12-26T18:00:00Z"
	}
	if sp.defendTS == "" {
		sp.defendTS = "2026-12-26T18:10:00Z"
	}
	if _, err := InitPacket(dir, "AD-GO", sp.worker, "reviewer-agent", true); err != nil {
		t.Fatalf("InitPacket: %v", err)
	}
	evDir := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(evDir, 0o755); err != nil {
		t.Fatal(err)
	}
	evFile := filepath.Join(evDir, "retest.log")
	if err := os.WriteFile(evFile, []byte("retest=PASS\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	evSHA, _ := HashFile(evFile, "sha256")
	metricsSHA, _ := HashFile(filepath.Join(dir, "METRICS.json"), "sha256")
	preregSHA, _ := HashFile(filepath.Join(dir, "PREREG.md"), "sha256")

	findings := sp.findings
	if findings == nil {
		findings = []map[string]any{
			{"id": "A1", "severity": "high", "target": "METRICS.json", "claim": "Boundary check missing"},
		}
	}
	attackObj := map[string]any{
		"attack_id":      "ATTACK-AD-01",
		"packet":         filepath.Base(dir),
		"worker":         sp.worker,
		"attacker":       sp.attacker,
		"metrics_sha256": metricsSHA,
		"prereg_sha256":  preregSHA,
		"timestamp":      sp.attackTS,
		"findings":       findings,
	}
	atkJSON, _ := json.MarshalIndent(attackObj, "", "  ")
	var atkPath string
	if sp.useJSON {
		atkPath = filepath.Join(dir, "ATTACK.json")
		if err := os.WriteFile(atkPath, append(atkJSON, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		atkPath = filepath.Join(dir, "ATTACK.md")
		body := "# ATTACK\n\n```json-attack\n" + string(atkJSON) + "\n```\n"
		if err := os.WriteFile(atkPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	atkRaw, _ := os.ReadFile(atkPath)
	atkSHA := sha256Bytes(atkRaw)

	disps := sp.dispositions
	if disps == nil {
		disps = []map[string]any{
			{
				"attack_id":         "A1",
				"disposition":       "mitigated",
				"evidence_type":     "retest-log",
				"evidence_location": "evidence/retest.log",
				"evidence_sha256":   evSHA,
				"residual_risk":     "none",
				"steering_note":     "Add check",
			},
		}
	}
	eb := sp.evBindings
	if eb == nil {
		eb = map[string]string{"evidence/retest.log": evSHA}
	}
	defendObj := map[string]any{
		"defend_id":         "DEFEND-AD-01",
		"packet":            filepath.Base(dir),
		"defender":          sp.defender,
		"responds_to":       "ATTACK-AD-01",
		"attack_sha256":     atkSHA,
		"timestamp":         sp.defendTS,
		"dispositions":      disps,
		"evidence_bindings": eb,
		"verdict":           sp.verdict,
	}
	dfdJSON, _ := json.MarshalIndent(defendObj, "", "  ")
	var dfdPath string
	if sp.useJSON {
		dfdPath = filepath.Join(dir, "DEFEND.json")
		if err := os.WriteFile(dfdPath, append(dfdJSON, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	} else {
		dfdPath = filepath.Join(dir, "DEFEND.md")
		body := "# DEFEND\n\n```json-defend\n" + string(dfdJSON) + "\n```\n"
		if err := os.WriteFile(dfdPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if sp.seal {
		if _, err := RunReviewGate(ReviewGateOptions{
			MetricsPath: filepath.Join(dir, "METRICS.json"),
			GatesPath:   filepath.Join(dir, "PREREG.md"),
			PreregPath:  filepath.Join(dir, "PREREG.md"),
			Writer:      sp.worker,
			Reviewer:    "reviewer-agent",
			OutPath:     filepath.Join(dir, "REVIEW.md"),
		}); err != nil {
			t.Fatalf("RunReviewGate: %v", err)
		}
		if _, err := SealPacket(dir, "sha256", false, false); err != nil {
			t.Fatalf("SealPacket: %v", err)
		}
	}
	return atkPath, dfdPath, evSHA
}

func TestDefendCheckValidMDAndJSON(t *testing.T) {
	p1 := filepath.Join(t.TempDir(), "p1")
	makeADPacket(t, p1, adSpec{})
	rep, err := CheckDefend(DefendOptions{PacketDir: p1})
	if err != nil {
		t.Fatalf("CheckDefend error: %v", err)
	}
	if !rep.OK {
		t.Fatalf("expected OK, problems: %v", rep.Problems)
	}
	if rep.Verdict != "MITIGATED" || !rep.Identities.Distinct || !rep.EvidenceChecked["A1"] {
		t.Fatalf("unexpected report: %+v", rep)
	}

	p2 := filepath.Join(t.TempDir(), "p2")
	atk, dfd, _ := makeADPacket(t, p2, adSpec{useJSON: true})
	rep2, err := CheckDefend(DefendOptions{PacketDir: p2, AttackPath: atk, DefendPath: dfd})
	if err != nil || !rep2.OK {
		t.Fatalf("JSON mode failed: err=%v rep=%+v", err, rep2)
	}
}

func TestDefendCheckMissingHighAndStrict(t *testing.T) {
	p := filepath.Join(t.TempDir(), "p")
	makeADPacket(t, p, adSpec{
		findings: []map[string]any{
			{"id": "A1", "severity": "high", "target": "METRICS.json", "claim": "h"},
			{"id": "A2", "severity": "medium", "target": "RESULT.md", "claim": "m"},
		},
		dispositions: []map[string]any{},
	})
	rep, err := CheckDefend(DefendOptions{PacketDir: p})
	if err != nil || rep.OK || len(rep.Findings.UnresolvedIDs) != 1 || rep.Findings.UnresolvedIDs[0] != "A1" {
		t.Fatalf("expected A1 unresolved, got err=%v rep=%+v", err, rep)
	}
	repS, err := CheckDefend(DefendOptions{PacketDir: p, Strict: true})
	if err != nil || repS.OK || len(repS.Findings.UnresolvedIDs) != 2 {
		t.Fatalf("expected 2 unresolved in strict mode, got err=%v rep=%+v", err, repS)
	}
}

func TestDefendCheckCriticalDispositionGates(t *testing.T) {
	for _, disp := range []string{"wont-fix", "deferred"} {
		p := filepath.Join(t.TempDir(), "c-"+disp)
		makeADPacket(t, p, adSpec{
			findings: []map[string]any{{"id": "C1", "severity": "critical", "target": "METRICS.json", "claim": "crit"}},
			dispositions: []map[string]any{{"attack_id": "C1", "disposition": disp, "evidence_type": "note",
				"residual_risk": "critical", "steering_note": "later"}},
			verdict: "PARTIAL",
		})
		rep, err := CheckDefend(DefendOptions{PacketDir: p})
		if err != nil || rep.OK {
			t.Fatalf("expected critical %s to fail: err=%v rep=%+v", disp, err, rep)
		}
	}

	pAR := filepath.Join(t.TempDir(), "c-ar")
	makeADPacket(t, pAR, adSpec{
		findings: []map[string]any{{"id": "C1", "severity": "critical", "target": "METRICS.json", "claim": "crit"}},
		dispositions: []map[string]any{{
			"attack_id": "C1", "disposition": "accepted-risk", "evidence_type": "ruling",
			"residual_risk": "medium", "approved_by": "human-operator",
		}},
		verdict: "ACCEPTED-RISK",
	})
	repNoFlag, _ := CheckDefend(DefendOptions{PacketDir: pAR})
	if repNoFlag.OK {
		t.Fatalf("expected accepted-risk on critical without flag to fail")
	}
	repWithFlag, err := CheckDefend(DefendOptions{PacketDir: pAR, AllowCriticalAcceptedRisk: true})
	if err != nil || !repWithFlag.OK {
		t.Fatalf("expected accepted-risk on critical with flag+approval to pass: err=%v problems=%v", err, repWithFlag.Problems)
	}
}

func TestDefendCheckHighDeferredRequirements(t *testing.T) {
	pBad := filepath.Join(t.TempDir(), "h-bad")
	makeADPacket(t, pBad, adSpec{
		dispositions: []map[string]any{{"attack_id": "A1", "disposition": "deferred", "evidence_type": "ticket"}},
		verdict:      "PARTIAL",
	})
	repBad, _ := CheckDefend(DefendOptions{PacketDir: pBad})
	if repBad.OK {
		t.Fatalf("expected high deferred without residual_risk+steering_note to fail")
	}
}

func TestDefendCheckIdentityCollisionAndPlaceholder(t *testing.T) {
	p1 := filepath.Join(t.TempDir(), "col")
	makeADPacket(t, p1, adSpec{worker: "Agent-X", attacker: "agent-x", defender: "def-y"})
	rep1, _ := CheckDefend(DefendOptions{PacketDir: p1})
	if rep1.OK || rep1.Identities.Distinct {
		t.Fatalf("expected identity collision failure: %+v", rep1)
	}

	p2 := filepath.Join(t.TempDir(), "ph")
	makeADPacket(t, p2, adSpec{worker: "worker-x", attacker: "tbd", defender: "def-y"})
	rep2, _ := CheckDefend(DefendOptions{PacketDir: p2})
	if rep2.OK || rep2.Identities.Distinct {
		t.Fatalf("expected placeholder identity failure: %+v", rep2)
	}
}

func TestDefendCheckHashMismatchesAndTraversalAndSymlink(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside.txt")
	_ = os.WriteFile(outside, []byte("secret\n"), 0o644)
	outSHA, _ := HashFile(outside, "sha256")

	pTrav := filepath.Join(base, "trav")
	makeADPacket(t, pTrav, adSpec{
		dispositions: []map[string]any{{
			"attack_id": "A1", "disposition": "mitigated", "evidence_type": "log",
			"evidence_location": "../outside.txt", "evidence_sha256": outSHA,
		}},
		evBindings: map[string]string{"../outside.txt": outSHA},
	})
	repT, err := CheckDefend(DefendOptions{PacketDir: pTrav})
	if err != nil || repT.OK || repT.EvidenceChecked["A1"] || repT.HashesChecked["evidence_bindings"] {
		t.Fatalf("expected traversal failure: err=%v rep=%+v", err, repT)
	}

	if runtime.GOOS != "windows" {
		pSym := filepath.Join(base, "sym")
		makeADPacket(t, pSym, adSpec{})
		_ = os.Symlink(outside, filepath.Join(pSym, "evidence", "link.log"))
		makeADPacket(t, pSym, adSpec{
			dispositions: []map[string]any{{
				"attack_id": "A1", "disposition": "mitigated", "evidence_type": "log",
				"evidence_location": "evidence/link.log", "evidence_sha256": outSHA,
			}},
			evBindings: map[string]string{"evidence/link.log": outSHA},
		})
		repS, err := CheckDefend(DefendOptions{PacketDir: pSym})
		if err != nil || repS.OK || repS.EvidenceChecked["A1"] {
			t.Fatalf("expected symlink escape failure: err=%v rep=%+v", err, repS)
		}
	}
}

func TestDefendCheckSelfCitationDupKeysInflationStaleTS(t *testing.T) {
	pSC := filepath.Join(t.TempDir(), "sc")
	atk, _, _ := makeADPacket(t, pSC, adSpec{})
	atkSHA, _ := HashFile(atk, "sha256")
	makeADPacket(t, pSC, adSpec{
		dispositions: []map[string]any{{
			"attack_id": "A1", "disposition": "mitigated", "evidence_type": "doc",
			"evidence_location": "DEFEND.md", "evidence_sha256": atkSHA,
		}},
	})
	repSC, _ := CheckDefend(DefendOptions{PacketDir: pSC})
	if repSC.OK {
		t.Fatalf("expected self-citation failure")
	}

	pDup := filepath.Join(t.TempDir(), "dup")
	makeADPacket(t, pDup, adSpec{})
	_ = os.WriteFile(filepath.Join(pDup, "DEFEND.md"),
		[]byte("# D\n\n```json-defend\n{\"verdict\":\"FAIL\",\"verdict\":\"MITIGATED\"}\n```\n"), 0o644)
	if _, err := CheckDefend(DefendOptions{PacketDir: pDup}); err == nil || !strings.Contains(err.Error(), "duplicate JSON key") {
		t.Fatalf("expected duplicate JSON key error, got %v", err)
	}

	pInf := filepath.Join(t.TempDir(), "inf")
	makeADPacket(t, pInf, adSpec{
		dispositions: []map[string]any{{
			"attack_id": "A1", "disposition": "partial", "evidence_type": "log",
			"evidence_location": "evidence/retest.log", "evidence_sha256": strings.Repeat("0", 64),
		}},
		verdict:  "MITIGATED",
		attackTS: "2026-12-26T18:10:00Z",
		defendTS: "2026-12-26T18:00:00Z",
	})
	repInf, _ := CheckDefend(DefendOptions{PacketDir: pInf})
	if repInf.OK {
		t.Fatalf("expected verdict inflation + stale timestamp failure")
	}
}

func TestVerifyRequireDefendAndMitigatedLedger(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vr")
	makeADPacket(t, p, adSpec{seal: true})
	vrep, err := VerifyPacketWithOptions(p, VerifyOptions{
		Algo:              "sha256",
		RequireReviewOnly: true,
		RequireVerdict:    "PASS",
		RequireDefend:     true,
	})
	if err != nil || !vrep.OK || vrep.DefendBinding == nil || !vrep.DefendBinding.OK {
		t.Fatalf("expected verify --require-defend PASS, got err=%v rep=%+v", err, vrep)
	}

	lp := filepath.Join(t.TempDir(), "LANE-LEDGER.md")
	if _, err := AppendRow(lp, "EVAL-42-ATTACK", "attacker-agent", "PASS", "findings=1", "", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, err := AppendRow(lp, "EVAL-42-DEFEND", "defender-agent", "MITIGATED", "all closed", "", nil, nil, false); err != nil {
		t.Fatal(err)
	}
	lrep := VerifyLedger(lp)
	if !lrep.OK || lrep.Rows != 2 {
		t.Fatalf("ledger verify failed: rep=%+v", lrep)
	}
}
