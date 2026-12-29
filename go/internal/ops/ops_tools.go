package ops

import (
	"bytes"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const DefaultMaxBytes = 5 * 1024 * 1024 // 5 MiB

var validRoles = []string{"worker", "reviewer", "attacker", "defender", "synthesizer"}

type roleSpec struct {
	mayWrite   []string
	neverTouch []string
}

var roleSpecs = map[string]roleSpec{
	"worker": {
		mayWrite:   []string{"CLAIM", "METRICS.json", "RESULT.md", "evidence/*"},
		neverTouch: []string{"PREREG.md (after run starts)", "REVIEW.md", "ATTACK.md", "DEFEND.md", "SYNTHESIZER.md", "SHA256SUMS"},
	},
	"reviewer": {
		mayWrite:   []string{"REVIEW.md"},
		neverTouch: []string{"CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "ATTACK.md", "DEFEND.md", "SHA256SUMS"},
	},
	"attacker": {
		mayWrite:   []string{"ATTACK.md"},
		neverTouch: []string{"CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "REVIEW.md", "DEFEND.md", "SHA256SUMS"},
	},
	"defender": {
		mayWrite:   []string{"DEFEND.md", "evidence/*"},
		neverTouch: []string{"CLAIM", "PREREG.md", "METRICS.json", "REVIEW.md", "ATTACK.md", "SHA256SUMS"},
	},
	"synthesizer": {
		mayWrite:   []string{"SYNTHESIZER.md", "UNCERTAINTY_PROBES.md"},
		neverTouch: []string{"CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "REVIEW.md", "ATTACK.md", "DEFEND.md", "SHA256SUMS"},
	},
}

var (
	pemPrivateKeyRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	tokenPrefixRe   = regexp.MustCompile(`(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|hf_[A-Za-z0-9]{20,})`)
	secretAssignRe  = regexp.MustCompile(`(?i)\b[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\b\s*[:=]\s*["']?([A-Za-z0-9+/=._-]{16,})["']?`)
	privateIPRe     = regexp.MustCompile(`\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`)
	homePathRe      = regexp.MustCompile(`(?:/home/[A-Za-z0-9._-]+|/Users/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)`)

	packetJobIDRe = regexp.MustCompile(`(?im)^#\s*(?:CLAIM|PREREG)\s*:\s*([^\s]+)`)
	writerMDRe    = regexp.MustCompile(`(?im)^\s*-\s*Writer:\s*(.+?)\s*$`)
	reviewerMDRe  = regexp.MustCompile(`(?im)^\s*-\s*Reviewer:\s*([^(\n]+)`)
	reviewHdrRe   = regexp.MustCompile(`(?m)^([A-Z0-9_]+):\s*(.+?)\s*$`)
	sinceDateRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reportSuffixRe = regexp.MustCompile(`(?i)-(?:PREREG|CLOSE|REVIEW|AUDIT|REOPEN|RETRY\d*)$`)

	placeholderSecretWords = []string{
		"redacted", "example", "placeholder", "changeme",
		"your_", "your-", "dummy", "fake", "test_only", "xxxx",
	}

	skipWalkDirs = map[string]bool{
		".git": true, "__pycache__": true, "node_modules": true,
		".venv": true, "venv": true, "site": true,
	}

	lintTextExts = []string{
		".md", ".txt", ".json", ".jsonl", ".yaml", ".yml", ".csv", ".tsv",
		".py", ".go", ".sh", ".env", ".log", ".toml", ".ini", ".cfg",
	}
)

// RenderRoleMD renders ROLE.md for init --role.
func RenderRoleMD(role, jobID string) (string, error) {
	r := strings.ToLower(strings.TrimSpace(role))
	spec, ok := roleSpecs[r]
	if !ok {
		return "", fmt.Errorf("invalid role %q; expected one of: %s", role, strings.Join(validRoles, ", "))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# ROLE: %s (%s)\n\n", r, jobID)
	b.WriteString("Role-scoped workspace contract. Separation of duties is enforced by sealed-ops gates.\n\n")
	b.WriteString("## May write\n")
	for _, p := range spec.mayWrite {
		fmt.Fprintf(&b, "- `%s`\n", p)
	}
	b.WriteString("\n## Must never touch\n")
	for _, p := range spec.neverTouch {
		fmt.Fprintf(&b, "- `%s`\n", p)
	}
	return b.String(), nil
}

// LintFinding is one finding from LintPacket (alphabetical JSON tags).
type LintFinding struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Message string `json:"message"`
	Rule    string `json:"rule"`
}

// LintReport is returned by LintPacket (alphabetical JSON tags).
type LintReport struct {
	FilesScanned int           `json:"files_scanned"`
	Findings     []LintFinding `json:"findings"`
	MaxBytes     int64         `json:"max_bytes"`
	Ok           bool          `json:"ok"`
	Packet       string        `json:"packet"`
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := map[rune]int{}
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	ent := 0.0
	n := float64(total)
	for _, c := range counts {
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

func isValidIPv4(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}

func isLintTextFile(rel string, raw []byte) bool {
	checkLen := len(raw)
	if checkLen > 4096 {
		checkLen = 4096
	}
	if bytes.IndexByte(raw[:checkLen], 0) >= 0 {
		return false
	}
	low := strings.ToLower(rel)
	for _, ext := range lintTextExts {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	if !strings.Contains(low, "/") && (low == "claim" || low == "sha256sums" || low == "md5sums") {
		return true
	}
	return utf8.Valid(raw)
}

// LintPacket scans a packet directory for secrets, private IPs, home paths, oversized files, and CR bytes.
func LintPacket(packetDir string, maxBytes int64) (*LintReport, error) {
	fi, err := os.Stat(packetDir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("packet directory not found: %s", packetDir)
	}
	if maxBytes < 1 {
		return nil, fmt.Errorf("max_bytes must be >= 1")
	}

	type fileEntry struct {
		rel  string
		full string
	}
	var allFiles []fileEntry
	err = filepath.WalkDir(packetDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path != packetDir && skipWalkDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(packetDir, path)
		if err != nil {
			return nil
		}
		allFiles = append(allFiles, fileEntry{rel: filepath.ToSlash(rel), full: path})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(allFiles, func(i, j int) bool { return allFiles[i].rel < allFiles[j].rel })

	findings := []LintFinding{}
	filesScanned := 0

	for _, fe := range allFiles {
		st, err := os.Lstat(fe.full)
		if err != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			continue
		}
		filesScanned++
		if st.Size() > maxBytes {
			findings = append(findings, LintFinding{
				File:    fe.rel,
				Line:    0,
				Message: fmt.Sprintf("file size %d bytes exceeds max-bytes cap (%d)", st.Size(), maxBytes),
				Rule:    "max-bytes",
			})
			continue
		}
		raw, err := os.ReadFile(fe.full)
		if err != nil {
			findings = append(findings, LintFinding{
				File:    fe.rel,
				Line:    0,
				Message: "cannot read file: " + err.Error(),
				Rule:    "io-error",
			})
			continue
		}
		if !isLintTextFile(fe.rel, raw) {
			continue
		}
		if bytes.IndexByte(raw, '\r') >= 0 {
			findings = append(findings, LintFinding{
				File:    fe.rel,
				Line:    0,
				Message: "file contains CR bytes (LF-only required)",
				Rule:    "cr-bytes",
			})
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		text = strings.ReplaceAll(text, "\r", "\n")
		lines := strings.Split(text, "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		for idx, line := range lines {
			lineno := idx + 1
			if strings.Contains(line, "sealed-ops: lint-ignore") {
				continue
			}
			if pemPrivateKeyRe.MatchString(line) {
				findings = append(findings, LintFinding{
					File: fe.rel, Line: lineno, Message: "private key PEM header detected", Rule: "secret",
				})
			} else if tokenPrefixRe.MatchString(line) {
				findings = append(findings, LintFinding{
					File: fe.rel, Line: lineno, Message: "credential/token prefix detected", Rule: "secret",
				})
			} else {
				matches := secretAssignRe.FindAllStringSubmatch(line, -1)
				for _, m := range matches {
					val := m[1]
					lowVal := strings.ToLower(val)
					isPlaceholder := false
					for _, w := range placeholderSecretWords {
						if strings.Contains(lowVal, w) {
							isPlaceholder = true
							break
						}
					}
					if isPlaceholder {
						continue
					}
					if shannonEntropy(val) >= 3.3 {
						findings = append(findings, LintFinding{
							File: fe.rel, Line: lineno, Message: "high-entropy secret assignment detected", Rule: "secret",
						})
						break
					}
				}
			}
			for _, ip := range privateIPRe.FindAllString(line, -1) {
				if isValidIPv4(ip) {
					findings = append(findings, LintFinding{
						File: fe.rel, Line: lineno, Message: "private IPv4 address detected: " + ip, Rule: "private-ip",
					})
					break
				}
			}
			if homePathRe.MatchString(line) {
				findings = append(findings, LintFinding{
					File: fe.rel, Line: lineno, Message: "absolute home directory path detected", Rule: "home-path",
				})
			}
		}
	}

	return &LintReport{
		FilesScanned: filesScanned,
		Findings:     findings,
		MaxBytes:     maxBytes,
		Ok:           len(findings) == 0,
		Packet:       packetDir,
	}, nil
}

type packetMeta struct {
	jobID         string
	roles         map[string]string
	verdict       string
	writerVerdict string
}

func readTextSafe(p string) string {
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(raw)
}

func extractPacketMeta(packetDir string) packetMeta {
	claimTxt := readTextSafe(filepath.Join(packetDir, "CLAIM"))
	preregTxt := readTextSafe(filepath.Join(packetDir, "PREREG.md"))
	reviewTxt := readTextSafe(filepath.Join(packetDir, "REVIEW.md"))

	jobID := ""
	for _, txt := range []string{claimTxt, preregTxt} {
		if m := packetJobIDRe.FindStringSubmatch(txt); m != nil {
			jobID = strings.TrimSpace(m[1])
			break
		}
	}
	if jobID == "" {
		jobID = filepath.Base(filepath.Clean(packetDir))
		if jobID == "" || jobID == "." {
			jobID = "JOB-001"
		}
	}

	roles := map[string]string{}
	for _, txt := range []string{claimTxt, preregTxt} {
		if _, has := roles["writer"]; !has {
			if m := writerMDRe.FindStringSubmatch(txt); m != nil {
				roles["writer"] = strings.TrimSpace(m[1])
			}
		}
	}
	if m := reviewerMDRe.FindStringSubmatch(preregTxt); m != nil {
		roles["reviewer"] = strings.TrimSpace(m[1])
	}

	verdict := ""
	writerVerdict := ""
	if reviewTxt != "" {
		hdrs := map[string]string{}
		for _, m := range reviewHdrRe.FindAllStringSubmatch(reviewTxt, -1) {
			hdrs[m[1]] = strings.TrimSpace(m[2])
		}
		if v := hdrs["VERDICT"]; v != "" {
			verdict = v
		}
		if v := hdrs["WRITER"]; v != "" {
			roles["writer"] = v
		}
		if v := hdrs["REVIEWER"]; v != "" {
			roles["reviewer"] = v
		}
		if v := hdrs["WRITER_VERDICT"]; v != "" {
			writerVerdict = strings.ToUpper(v)
		}
	}

	for _, sc := range []struct {
		stem   string
		tag    string
		keyMap [][2]string
	}{
		{"ATTACK", "json-attack", [][2]string{{"worker", "writer"}, {"attacker", "attacker"}}},
		{"DEFEND", "json-defend", [][2]string{{"defender", "defender"}}},
		{"SYNTHESIZER", "json-synthesizer", [][2]string{{"synthesizer", "synthesizer"}}},
	} {
		for _, ext := range []string{".md", ".json"} {
			cand := filepath.Join(packetDir, sc.stem+ext)
			if fi, err := os.Lstat(cand); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() {
				if rec, _, err := loadDefendRecord(cand, sc.tag, sc.stem); err == nil {
					for _, km := range sc.keyMap {
						if s, ok := rec[km[0]].(string); ok && strings.TrimSpace(s) != "" {
							roles[km[1]] = strings.TrimSpace(s)
						}
					}
				}
				break
			}
		}
	}

	return packetMeta{jobID: jobID, roles: roles, verdict: verdict, writerVerdict: writerVerdict}
}

func fileExistsRegular(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

func hasSidecarFile(packetDir, stem string) bool {
	return fileExistsRegular(filepath.Join(packetDir, stem+".md")) || fileExistsRegular(filepath.Join(packetDir, stem+".json"))
}

// NextReport is returned by NextStep (alphabetical JSON tags).
type NextReport struct {
	Command string `json:"command"`
	JobID   string `json:"job_id"`
	Ok      bool   `json:"ok"`
	Packet  string `json:"packet"`
	Reason  string `json:"reason"`
	Stage   string `json:"stage"`
}

// NextStep returns the single next command a packet needs.
func NextStep(packetDir string) (*NextReport, error) {
	fi, err := os.Stat(packetDir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("packet directory not found: %s", packetDir)
	}
	pstr := packetDir
	meta := extractPacketMeta(packetDir)
	jobID := meta.jobID
	writer := meta.roles["writer"]
	if writer == "" {
		writer = "worker-agent"
	}
	reviewer := meta.roles["reviewer"]
	if reviewer == "" {
		reviewer = "reviewer-agent"
	}

	hasClaim := fileExistsRegular(filepath.Join(packetDir, "CLAIM"))
	hasPrereg := fileExistsRegular(filepath.Join(packetDir, "PREREG.md"))
	hasMetrics := fileExistsRegular(filepath.Join(packetDir, "METRICS.json"))
	hasReview := fileExistsRegular(filepath.Join(packetDir, "REVIEW.md"))
	hasAttack := hasSidecarFile(packetDir, "ATTACK")
	hasDefend := hasSidecarFile(packetDir, "DEFEND")
	hasProbes := hasSidecarFile(packetDir, "UNCERTAINTY_PROBES")
	hasSynth := hasSidecarFile(packetDir, "SYNTHESIZER")
	hasManifest := fileExistsRegular(filepath.Join(packetDir, "SHA256SUMS")) || fileExistsRegular(filepath.Join(packetDir, "MD5SUMS"))

	if !hasClaim && !hasPrereg {
		return &NextReport{
			Command: fmt.Sprintf("sealed-ops init %s", pstr),
			JobID:   jobID, Ok: true, Packet: pstr,
			Reason: "packet directory has no CLAIM or PREREG.md", Stage: "scaffolded",
		}, nil
	}
	if !hasMetrics {
		return &NextReport{
			Command: fmt.Sprintf("sealed-ops prereg %s/PREREG.md --ledger LANE-LEDGER.md --job-id %s-PREREG --owner %s", pstr, jobID, writer),
			JobID:   jobID, Ok: true, Packet: pstr,
			Reason: "PREREG.md present; log prereg commitment and produce METRICS.json", Stage: "scaffolded",
		}, nil
	}
	if !hasReview {
		return &NextReport{
			Command: fmt.Sprintf("sealed-ops review-gate --metrics %s/METRICS.json --gates %s/PREREG.md --writer %s --reviewer %s --out %s/REVIEW.md", pstr, pstr, writer, reviewer, pstr),
			JobID:   jobID, Ok: true, Packet: pstr,
			Reason: "METRICS.json present; run independent review-gate to produce REVIEW.md", Stage: "preregistered",
		}, nil
	}
	if hasAttack && !hasDefend {
		return &NextReport{
			Command: fmt.Sprintf("sealed-ops defend-check %s --json", pstr),
			JobID:   jobID, Ok: true, Packet: pstr,
			Reason: "ATTACK present without DEFEND; write DEFEND.md and run defend-check", Stage: "reviewed",
		}, nil
	}
	if hasAttack && hasDefend {
		drep, err := CheckDefend(DefendOptions{PacketDir: packetDir})
		if err != nil {
			return &NextReport{
				Command: fmt.Sprintf("sealed-ops defend-check %s --json", pstr),
				JobID:   jobID, Ok: true, Packet: pstr,
				Reason: "defend-check failed to parse ATTACK/DEFEND", Stage: "reviewed",
			}, nil
		}
		if !drep.OK {
			return &NextReport{
				Command: fmt.Sprintf("sealed-ops defend-check %s --json", pstr),
				JobID:   jobID, Ok: true, Packet: pstr,
				Reason: "defend-check has unresolved blocking findings or hash mismatches", Stage: "reviewed",
			}, nil
		}
	}
	if hasProbes || hasSynth {
		srep, err := CheckSynthesis(SynthesisOptions{PacketDir: packetDir})
		stage := "reviewed"
		if hasDefend {
			stage = "defended"
		}
		if err != nil {
			return &NextReport{
				Command: fmt.Sprintf("sealed-ops synthesis-check %s --json", pstr),
				JobID:   jobID, Ok: true, Packet: pstr,
				Reason: "synthesis-check failed to parse sidecars", Stage: stage,
			}, nil
		}
		if !srep.Ok {
			return &NextReport{
				Command: fmt.Sprintf("sealed-ops synthesis-check %s --json", pstr),
				JobID:   jobID, Ok: true, Packet: pstr,
				Reason: "synthesis-check failed", Stage: stage,
			}, nil
		}
	}

	if !hasManifest {
		stage := "reviewed"
		if hasDefend {
			stage = "defended"
		}
		lrep, _ := LintPacket(packetDir, DefaultMaxBytes)
		if lrep != nil && !lrep.Ok {
			return &NextReport{
				Command: fmt.Sprintf("sealed-ops lint %s --json", pstr),
				JobID:   jobID, Ok: true, Packet: pstr,
				Reason: fmt.Sprintf("security lint found %d issue(s) before seal", len(lrep.Findings)), Stage: stage,
			}, nil
		}
		return &NextReport{
			Command: fmt.Sprintf("sealed-ops seal %s", pstr),
			JobID:   jobID, Ok: true, Packet: pstr,
			Reason: "packet ready to seal into SHA256SUMS", Stage: stage,
		}, nil
	}

	extraFlags := ""
	if hasAttack && hasDefend {
		extraFlags += " --require-defend"
	}
	if hasSynth {
		extraFlags += " --require-synthesis"
	}
	vrep, err := VerifyPacketWithOptions(packetDir, VerifyOptions{
		RequireReviewOnly: true,
		RequireDefend:     hasAttack && hasDefend,
		RequireSynthesis:  hasSynth,
	})
	if err != nil || !vrep.OK {
		nProb := 1
		if vrep != nil {
			nProb = len(vrep.Problems)
		}
		return &NextReport{
			Command: fmt.Sprintf("sealed-ops verify %s --require-review-only%s", pstr, extraFlags),
			JobID:   jobID, Ok: true, Packet: pstr,
			Reason: fmt.Sprintf("sealed packet failed verify (%d problem(s))", nProb), Stage: "sealed",
		}, nil
	}
	return &NextReport{
		Command: fmt.Sprintf(`sealed-ops ledger-append LANE-LEDGER.md --job-id %s-CLOSE --owner human-approver --status PASS --notes "verified %s"`, jobID, pstr),
		JobID:   jobID, Ok: true, Packet: pstr,
		Reason: "packet verified; ready for human promotion and ledger close", Stage: "verified",
	}, nil
}

// StatusLedgerSummary summarizes the ledger in FleetStatus (alphabetical JSON tags).
type StatusLedgerSummary struct {
	HeadSHA256 *string  `json:"head_sha256"`
	Ok         bool     `json:"ok"`
	Path       string   `json:"path"`
	Problems   []string `json:"problems"`
	Rows       int      `json:"rows"`
}

// StatusPacketRow is one packet row in FleetStatus (alphabetical JSON tags).
type StatusPacketRow struct {
	AgeSeconds int64             `json:"age_seconds"`
	JobID      string            `json:"job_id"`
	NextStep   string            `json:"next_step"`
	Path       string            `json:"path"`
	Problems   []string          `json:"problems"`
	Roles      map[string]string `json:"roles"`
	Stage      string            `json:"stage"`
	Verdict    string            `json:"verdict"`
}

// StatusSummary holds counts for FleetStatus (alphabetical JSON tags).
type StatusSummary struct {
	ByStage      map[string]int `json:"by_stage"`
	Total        int            `json:"total"`
	WithProblems int            `json:"with_problems"`
}

// StatusReport is returned by FleetStatus (alphabetical JSON tags).
type StatusReport struct {
	Ledger  *StatusLedgerSummary `json:"ledger"`
	Ok      bool                 `json:"ok"`
	Packets []StatusPacketRow    `json:"packets"`
	Root    string               `json:"root"`
	Summary StatusSummary        `json:"summary"`
}

func newestMtime(packetDir string) int64 {
	var newest int64
	_ = filepath.WalkDir(packetDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != packetDir && skipWalkDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		st, err := os.Lstat(path)
		if err == nil && st.Mode().IsRegular() {
			if mt := st.ModTime().Unix(); mt > newest {
				newest = mt
			}
		}
		return nil
	})
	return newest
}

// FleetStatus walks every packet under root and returns fleet status + optional ledger state.
func FleetStatus(rootDir, ledgerPath string) (*StatusReport, error) {
	fi, err := os.Stat(rootDir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("root directory not found: %s", rootDir)
	}

	var ledgerInfo *StatusLedgerSummary
	if ledgerPath != "" {
		if _, err := os.Stat(ledgerPath); err != nil {
			return nil, err
		}
		lrep := VerifyLedger(ledgerPath)
		headPtr := lrep.HeadSHA256
		probs := lrep.Problems
		if probs == nil {
			probs = []string{}
		}
		ledgerInfo = &StatusLedgerSummary{
			HeadSHA256: headPtr,
			Ok:         lrep.OK,
			Path:       ledgerPath,
			Problems:   probs,
			Rows:       lrep.Rows,
		}
	}

	type pktEntry struct {
		rel  string
		full string
	}
	var pktDirs []pktEntry
	err = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if path != rootDir && skipWalkDirs[d.Name()] {
			return filepath.SkipDir
		}
		if fileExistsRegular(filepath.Join(path, "CLAIM")) || fileExistsRegular(filepath.Join(path, "PREREG.md")) {
			rel, err := filepath.Rel(rootDir, path)
			if err == nil {
				pktDirs = append(pktDirs, pktEntry{rel: filepath.ToSlash(rel), full: path})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(pktDirs, func(i, j int) bool { return pktDirs[i].rel < pktDirs[j].rel })

	now := time.Now().Unix()
	rows := []StatusPacketRow{}
	byStage := map[string]int{}
	withProblems := 0

	for _, pe := range pktDirs {
		meta := extractPacketMeta(pe.full)
		nxt, _ := NextStep(pe.full)
		hasAttack := hasSidecarFile(pe.full, "ATTACK")
		hasDefend := hasSidecarFile(pe.full, "DEFEND")
		hasSynth := hasSidecarFile(pe.full, "SYNTHESIZER")
		hasManifest := fileExistsRegular(filepath.Join(pe.full, "SHA256SUMS")) || fileExistsRegular(filepath.Join(pe.full, "MD5SUMS"))

		problems := []string{}
		if hasManifest {
			vrep, err := VerifyPacketWithOptions(pe.full, VerifyOptions{
				RequireReviewOnly: true,
				RequireDefend:     hasAttack && hasDefend,
				RequireSynthesis:  hasSynth,
			})
			if err != nil {
				problems = append(problems, err.Error())
			} else {
				problems = append(problems, vrep.Problems...)
			}
		} else {
			if hasAttack && hasDefend {
				drep, err := CheckDefend(DefendOptions{PacketDir: pe.full})
				if err != nil {
					problems = append(problems, "defend-check: "+err.Error())
				} else {
					problems = append(problems, drep.Problems...)
				}
			}
			if hasSynth {
				srep, err := CheckSynthesis(SynthesisOptions{PacketDir: pe.full})
				if err != nil {
					problems = append(problems, "synthesis-check: "+err.Error())
				} else {
					problems = append(problems, srep.Problems...)
				}
			}
		}

		newest := newestMtime(pe.full)
		var age int64
		if newest > 0 && now > newest {
			age = now - newest
		}
		stage := "scaffolded"
		nextCmd := ""
		if nxt != nil {
			stage = nxt.Stage
			nextCmd = nxt.Command
		}
		byStage[stage]++
		if len(problems) > 0 {
			withProblems++
		}
		rows = append(rows, StatusPacketRow{
			AgeSeconds: age,
			JobID:      meta.jobID,
			NextStep:   nextCmd,
			Path:       pe.rel,
			Problems:   problems,
			Roles:      meta.roles,
			Stage:      stage,
			Verdict:    meta.verdict,
		})
	}

	ok := (ledgerInfo == nil || ledgerInfo.Ok) && withProblems == 0
	return &StatusReport{
		Ledger:  ledgerInfo,
		Ok:      ok,
		Packets: rows,
		Root:    rootDir,
		Summary: StatusSummary{
			ByStage:      byStage,
			Total:        len(rows),
			WithProblems: withProblems,
		},
	}, nil
}

// FormatStatusMD renders FleetStatus as Markdown.
func FormatStatusMD(rep *StatusReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# sealed-ops fleet status (`%s`)\n\n", rep.Root)
	if rep.Ledger != nil {
		chain := "FAIL"
		if rep.Ledger.Ok {
			chain = "PASS"
		}
		head := "-"
		if rep.Ledger.HeadSHA256 != nil && *rep.Ledger.HeadSHA256 != "" {
			head = *rep.Ledger.HeadSHA256
		}
		fmt.Fprintf(&b, "- Ledger: `%s` (%d rows, chain=%s, head=`%s`)\n", rep.Ledger.Path, rep.Ledger.Rows, chain, head)
	}
	fmt.Fprintf(&b, "- Packets: %d total, %d with problems\n\n", rep.Summary.Total, rep.Summary.WithProblems)
	b.WriteString("| Path | Job ID | Stage | Verdict | Roles | Age (s) | Problems | Next Step |\n")
	b.WriteString("| --- | --- | --- | --- | --- | ---: | ---: | --- |\n")
	for _, p := range rep.Packets {
		var rkeys []string
		for k := range p.Roles {
			rkeys = append(rkeys, k)
		}
		sort.Strings(rkeys)
		var rparts []string
		for _, k := range rkeys {
			rparts = append(rparts, fmt.Sprintf("%s=%s", k, p.Roles[k]))
		}
		rstr := "-"
		if len(rparts) > 0 {
			rstr = strings.Join(rparts, ", ")
		}
		v := p.Verdict
		if v == "" {
			v = "-"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %d | `%s` |\n",
			p.Path, p.JobID, p.Stage, v, rstr, p.AgeSeconds, len(p.Problems), p.NextStep)
	}
	return b.String()
}

// LedgerReportResult is returned by LedgerReport (alphabetical JSON tags).
type LedgerReportResult struct {
	AttackFindingsBySeverity   map[string]int    `json:"attack_findings_by_severity"`
	FirstPassGateRate          *float64          `json:"first_pass_gate_rate"`
	Ledger                     string            `json:"ledger"`
	MedianPreregToCloseSeconds *int64            `json:"median_prereg_to_close_seconds"`
	MetricDefinitions          map[string]string `json:"metric_definitions"`
	ReopenCount                int               `json:"reopen_count"`
	ReviewRejectionRate        *float64          `json:"review_rejection_rate"`
	ReviewerCatchRate          *float64          `json:"reviewer_catch_rate"`
	RowsByOwner                map[string]int    `json:"rows_by_owner"`
	RowsByStatus               map[string]int    `json:"rows_by_status"`
	RowsTotal                  int               `json:"rows_total"`
	Since                      *string           `json:"since"`
}

var metricDefinitions = map[string]string{
	"first_pass_gate_rate":           "Fraction of base job IDs with at least 1 PASS/FAIL outcome row whose first chronological outcome is PASS (null if 0 jobs).",
	"review_rejection_rate":          "Fraction of all PASS/FAIL rows whose status is FAIL (null if 0 PASS/FAIL rows).",
	"attack_findings_by_severity":    "Count of ATTACK findings by severity across packets under --packets (null if --packets not provided).",
	"median_prereg_to_close_seconds": "Median elapsed seconds between a base job ID's first PREREG row (-PREREG suffix or status PREREG) and its closing row (-CLOSE suffix or terminal PASS/CLOSED/PROMOTED after PREREG) (null if 0 paired jobs).",
	"reopen_count":                   "Number of base job IDs that had a FAIL/HOLD/REOPEN row followed chronologically by another row for the same base job ID.",
	"reviewer_catch_rate":            "Among packets under --packets where writer claimed PASS (REVIEW.md WRITER_VERDICT: PASS), fraction where REVIEW.md VERDICT is FAIL (null if --packets not provided or 0 derivable packets).",
}

func parseSinceTime(since string) (time.Time, error) {
	s := strings.TrimSpace(since)
	if sinceDateRe.MatchString(s) {
		return time.Parse(time.RFC3339, s+"T00:00:00Z")
	}
	t, err := ValidateTimestamp(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --since UTC date/timestamp: %q (use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ)", since)
	}
	return t, nil
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

// LedgerReport computes effectiveness metrics from a ledger and optional packets root.
func LedgerReport(ledgerPath, since, packetsRoot string) (*LedgerReportResult, error) {
	fi, err := os.Stat(ledgerPath)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("ledger not found: %s", ledgerPath)
	}
	var sincePtr *string
	var sinceDT *time.Time
	if since != "" {
		t, err := parseSinceTime(since)
		if err != nil {
			return nil, err
		}
		s := since
		sincePtr = &s
		sinceDT = &t
	}

	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		return nil, err
	}
	allRows := parseLedger(string(raw))
	var rows []LedgerRow
	for _, r := range allRows {
		if sinceDT != nil {
			dt, err := ValidateTimestamp(r.Timestamp)
			if err != nil || dt.Before(*sinceDT) {
				continue
			}
		}
		rows = append(rows, r)
	}

	rowsByStatus := map[string]int{}
	rowsByOwner := map[string]int{}
	byBase := map[string][]LedgerRow{}
	passFailTotal := 0
	failTotal := 0

	for _, r := range rows {
		st := strings.ToUpper(strings.TrimSpace(r.Status))
		ow := strings.TrimSpace(r.Owner)
		rowsByStatus[st]++
		rowsByOwner[ow]++
		if st == "PASS" || st == "FAIL" {
			passFailTotal++
			if st == "FAIL" {
				failTotal++
			}
		}
		b := reportSuffixRe.ReplaceAllString(baseJobID(r.JobID), "")
		byBase[b] = append(byBase[b], r)
	}

	firstPassJobs := 0
	outcomeJobs := 0
	var durations []float64
	reopenCount := 0

	for _, brows := range byBase {
		firstOutcome := ""
		var preregDT *time.Time
		var closeDT *time.Time
		sawFailLike := false
		reopened := false

		for _, r := range brows {
			st := strings.ToUpper(strings.TrimSpace(r.Status))
			jid := strings.ToUpper(strings.TrimSpace(r.JobID))
			dt, dtErr := ValidateTimestamp(r.Timestamp)

			if sawFailLike && !reopened {
				reopened = true
			}
			if (st == "PASS" || st == "FAIL") && firstOutcome == "" {
				firstOutcome = st
			}
			if st == "FAIL" || st == "HOLD" || st == "REOPEN" {
				sawFailLike = true
			}
			if preregDT == nil && (strings.HasSuffix(jid, "-PREREG") || st == "PREREG") && dtErr == nil {
				t := dt
				preregDT = &t
			} else if preregDT != nil && dtErr == nil && !dt.Before(*preregDT) {
				if strings.HasSuffix(jid, "-CLOSE") || st == "PASS" || st == "CLOSED" || st == "PROMOTED" {
					t := dt
					closeDT = &t
				}
			}
		}
		if firstOutcome != "" {
			outcomeJobs++
			if firstOutcome == "PASS" {
				firstPassJobs++
			}
		}
		if preregDT != nil && closeDT != nil {
			durations = append(durations, closeDT.Sub(*preregDT).Seconds())
		}
		if reopened {
			reopenCount++
		}
	}

	var firstPassRate *float64
	if outcomeJobs > 0 {
		v := round4(float64(firstPassJobs) / float64(outcomeJobs))
		firstPassRate = &v
	}
	var rejectionRate *float64
	if passFailTotal > 0 {
		v := round4(float64(failTotal) / float64(passFailTotal))
		rejectionRate = &v
	}
	var medianClose *int64
	if len(durations) > 0 {
		sort.Float64s(durations)
		n := len(durations)
		var med float64
		if n%2 == 1 {
			med = durations[n/2]
		} else {
			med = (durations[n/2-1] + durations[n/2]) / 2.0
		}
		v := int64(math.Round(med))
		medianClose = &v
	}

	var attackFindings map[string]int
	var reviewerCatchRate *float64
	if packetsRoot != "" {
		pfi, err := os.Stat(packetsRoot)
		if err != nil || !pfi.IsDir() {
			return nil, fmt.Errorf("packets directory not found: %s", packetsRoot)
		}
		attackFindings = map[string]int{"critical": 0, "high": 0, "low": 0, "medium": 0}
		writerClaimedPass := 0
		reviewerCaught := 0
		_ = filepath.WalkDir(packetsRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || !d.IsDir() {
				return nil
			}
			if path != packetsRoot && skipWalkDirs[d.Name()] {
				return filepath.SkipDir
			}
			if !fileExistsRegular(filepath.Join(path, "CLAIM")) && !fileExistsRegular(filepath.Join(path, "PREREG.md")) {
				return nil
			}
			for _, ext := range []string{".md", ".json"} {
				ac := filepath.Join(path, "ATTACK"+ext)
				if fi, err := os.Lstat(ac); err == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode().IsRegular() {
					if rec, _, err := loadDefendRecord(ac, "json-attack", "ATTACK"); err == nil {
						if flist, ok := rec["findings"].([]any); ok {
							for _, item := range flist {
								if fm, ok := item.(map[string]any); ok {
									sev := strings.ToLower(strOrEmpty(fm["severity"]))
									if _, exists := attackFindings[sev]; exists {
										attackFindings[sev]++
									}
								}
							}
						}
					}
					break
				}
			}
			meta := extractPacketMeta(path)
			if meta.writerVerdict == "PASS" && meta.verdict != "" {
				writerClaimedPass++
				if strings.ToUpper(meta.verdict) == "FAIL" {
					reviewerCaught++
				}
			}
			return nil
		})
		if writerClaimedPass > 0 {
			v := round4(float64(reviewerCaught) / float64(writerClaimedPass))
			reviewerCatchRate = &v
		}
	}

	return &LedgerReportResult{
		AttackFindingsBySeverity:   attackFindings,
		FirstPassGateRate:          firstPassRate,
		Ledger:                     ledgerPath,
		MedianPreregToCloseSeconds: medianClose,
		MetricDefinitions:          metricDefinitions,
		ReopenCount:                reopenCount,
		ReviewRejectionRate:        rejectionRate,
		ReviewerCatchRate:          reviewerCatchRate,
		RowsByOwner:                rowsByOwner,
		RowsByStatus:               rowsByStatus,
		RowsTotal:                  len(rows),
		Since:                      sincePtr,
	}, nil
}

// FormatReportMD renders LedgerReportResult as Markdown.
func FormatReportMD(rep *LedgerReportResult) string {
	pct := func(v *float64) string {
		if v == nil {
			return "n/a"
		}
		return fmt.Sprintf("%.1f%%", *v*100)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# sealed-ops effectiveness report (`%s`)\n\n", rep.Ledger)
	sinceNote := ""
	if rep.Since != nil && *rep.Since != "" {
		sinceNote = fmt.Sprintf(" (since `%s`)", *rep.Since)
	}
	fmt.Fprintf(&b, "- Rows analyzed: **%d**%s\n", rep.RowsTotal, sinceNote)
	fmt.Fprintf(&b, "- First-pass gate rate: **%s**\n", pct(rep.FirstPassGateRate))
	fmt.Fprintf(&b, "- Review rejection rate: **%s**\n", pct(rep.ReviewRejectionRate))
	fmt.Fprintf(&b, "- Reviewer catch rate: **%s**\n", pct(rep.ReviewerCatchRate))
	medStr := "n/a"
	if rep.MedianPreregToCloseSeconds != nil {
		medStr = strconv.FormatInt(*rep.MedianPreregToCloseSeconds, 10)
	}
	fmt.Fprintf(&b, "- Median prereg-to-close (s): **%s**\n", medStr)
	fmt.Fprintf(&b, "- Reopen / redo count: **%d**\n\n", rep.ReopenCount)

	b.WriteString("## Rows by status\n")
	var skeys []string
	for k := range rep.RowsByStatus {
		skeys = append(skeys, k)
	}
	sort.Strings(skeys)
	for _, k := range skeys {
		fmt.Fprintf(&b, "- `%s`: %d\n", k, rep.RowsByStatus[k])
	}
	b.WriteString("\n## Rows by owner\n")
	var okeys []string
	for k := range rep.RowsByOwner {
		okeys = append(okeys, k)
	}
	sort.Strings(okeys)
	for _, k := range okeys {
		fmt.Fprintf(&b, "- `%s`: %d\n", k, rep.RowsByOwner[k])
	}
	if rep.AttackFindingsBySeverity != nil {
		b.WriteString("\n## Attack findings by severity\n")
		for _, k := range []string{"critical", "high", "medium", "low"} {
			fmt.Fprintf(&b, "- `%s`: %d\n", k, rep.AttackFindingsBySeverity[k])
		}
	}
	return b.String()
}
