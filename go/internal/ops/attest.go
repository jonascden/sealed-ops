package ops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	InTotoStatementType    = "https://in-toto.io/Statement/v1"
	SealedOpsPredicateType = "https://github.com/jonascden/sealed-ops/attestation/review/v1"
	SSHSignNamespace       = "sealed-ops"
)

// AttestationError is returned when attestation generation or signing fails (exit code 5).
type AttestationError struct {
	Msg string
}

func (e *AttestationError) Error() string { return e.Msg }

// ReviewMetadata holds structured fields extracted from REVIEW.md.
type ReviewMetadata struct {
	Writer        string
	Reviewer      string
	Verdict       string
	MetricsSHA256 string
	PreregSHA256  string
	GatesSHA256   string
}

var (
	reWriterLine  = regexp.MustCompile(`^-\s*Writer:\s*(.+?)\s*$`)
	reReviewLine  = regexp.MustCompile(`^-\s*Reviewer:\s*(.+?)\s*$`)
	reRoleSuffix  = regexp.MustCompile(`\s*\((?:claimed|verdict)\s+[^)]+\)\s*$`)
	reVerdictLine = regexp.MustCompile(`^VERDICT:\s*([A-Za-z0-9_-]+)\s*$`)
	reMetricsSHA  = regexp.MustCompile(`^(?:-\s*)?METRICS_SHA256:\s*([0-9a-fA-F]{64})\s*$`)
	rePreregSHA   = regexp.MustCompile(`^(?:-\s*)?PREREG_SHA256:\s*([0-9a-fA-F]{64})\s*$`)
	reGatesSHA    = regexp.MustCompile(`^(?:-\s*)?GATES_SHA256:\s*([0-9a-fA-F]{64})\s*$`)
	hex64Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hex64AnyRe    = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// ParseReviewMetadata extracts Writer, Reviewer, Verdict, and SHA-256 bindings from REVIEW.md.
func ParseReviewMetadata(reviewText string) ReviewMetadata {
	var meta ReviewMetadata
	for _, raw := range strings.Split(reviewText, "\n") {
		s := strings.TrimSpace(raw)
		if meta.Writer == "" {
			if m := reWriterLine.FindStringSubmatch(s); m != nil {
				meta.Writer = strings.TrimSpace(reRoleSuffix.ReplaceAllString(m[1], ""))
				continue
			}
		}
		if meta.Reviewer == "" {
			if m := reReviewLine.FindStringSubmatch(s); m != nil {
				meta.Reviewer = strings.TrimSpace(reRoleSuffix.ReplaceAllString(m[1], ""))
				continue
			}
		}
		if m := reVerdictLine.FindStringSubmatch(s); m != nil {
			meta.Verdict = strings.ToUpper(m[1])
			continue
		}
		if m := reMetricsSHA.FindStringSubmatch(s); m != nil {
			meta.MetricsSHA256 = strings.ToLower(m[1])
			continue
		}
		if m := rePreregSHA.FindStringSubmatch(s); m != nil {
			meta.PreregSHA256 = strings.ToLower(m[1])
			continue
		}
		if m := reGatesSHA.FindStringSubmatch(s); m != nil {
			meta.GatesSHA256 = strings.ToLower(m[1])
			continue
		}
	}
	return meta
}

// InTotoSubject is one subject entry in an in-toto Statement v1.
type InTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// SealedOpsPredicate is the review predicate embedded in ATTESTATION.json.
type SealedOpsPredicate struct {
	PacketDir        string `json:"packet_dir"`
	Writer           string `json:"writer"`
	Reviewer         string `json:"reviewer"`
	Verdict          string `json:"verdict"`
	LedgerHeadSHA256 string `json:"ledger_head_sha256,omitempty"`
	CreatedAtUTC     string `json:"created_at_utc"`
}

// InTotoStatement is an in-toto Statement v1 JSON envelope.
type InTotoStatement struct {
	Type          string             `json:"_type"`
	Subject       []InTotoSubject    `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     SealedOpsPredicate `json:"predicate"`
}

// AttestOptions holds inputs for CreateAttestation.
type AttestOptions struct {
	PacketDir  string
	OutPath    string
	Writer     string
	Reviewer   string
	Verdict    string
	LedgerHead string
	SignKey    string
	Timestamp  string
}

// AttestResult is returned by CreateAttestation.
type AttestResult struct {
	Packet            string  `json:"packet"`
	Attestation       string  `json:"attestation"`
	AttestationSHA256 string  `json:"attestation_sha256"`
	Signature         *string `json:"signature"`
	Signed            bool    `json:"signed"`
	Subjects          int     `json:"subjects"`
	Writer            string  `json:"writer"`
	Reviewer          string  `json:"reviewer"`
	Verdict           string  `json:"verdict"`
}

// CreateAttestation generates an in-toto Statement v1 JSON file and optionally signs it with OpenSSH.
func CreateAttestation(opts AttestOptions) (*AttestResult, error) {
	info, err := os.Stat(opts.PacketDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("packet directory not found: %s", opts.PacketDir)
	}
	for _, req := range []string{"SHA256SUMS", "METRICS.json", "REVIEW.md"} {
		st, err := os.Stat(filepath.Join(opts.PacketDir, req))
		if err != nil || st.IsDir() {
			return nil, &AttestationError{Msg: "cannot attest; required file missing: " + req}
		}
	}

	revBytes, err := os.ReadFile(filepath.Join(opts.PacketDir, "REVIEW.md"))
	if err != nil {
		return nil, err
	}
	meta := ParseReviewMetadata(string(revBytes))
	effWriter := strings.TrimSpace(opts.Writer)
	if effWriter == "" {
		effWriter = meta.Writer
	}
	effReviewer := strings.TrimSpace(opts.Reviewer)
	if effReviewer == "" {
		effReviewer = meta.Reviewer
	}
	effVerdict := strings.ToUpper(strings.TrimSpace(opts.Verdict))
	if effVerdict == "" {
		effVerdict = meta.Verdict
	}
	if effWriter == "" {
		return nil, &AttestationError{Msg: "writer not found in REVIEW.md and not passed via --writer"}
	}
	if effReviewer == "" {
		return nil, &AttestationError{Msg: "reviewer not found in REVIEW.md and not passed via --reviewer"}
	}
	if effVerdict == "" {
		return nil, &AttestationError{Msg: "verdict not found in REVIEW.md and not passed via --verdict"}
	}

	subjectFiles := []string{"METRICS.json", "REVIEW.md", "SHA256SUMS"}
	if st, err := os.Stat(filepath.Join(opts.PacketDir, "PREREG.md")); err == nil && !st.IsDir() {
		subjectFiles = append(subjectFiles, "PREREG.md")
	}
	sort.Strings(subjectFiles)

	subjects := make([]InTotoSubject, 0, len(subjectFiles))
	for _, rel := range subjectFiles {
		h, err := HashFile(filepath.Join(opts.PacketDir, rel), "sha256")
		if err != nil {
			return nil, err
		}
		subjects = append(subjects, InTotoSubject{
			Name:   rel,
			Digest: map[string]string{"sha256": h},
		})
	}

	ts := strings.TrimSpace(opts.Timestamp)
	if ts == "" {
		ts = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	}
	pred := SealedOpsPredicate{
		PacketDir:    filepath.Base(filepath.Clean(opts.PacketDir)),
		Writer:       effWriter,
		Reviewer:     effReviewer,
		Verdict:      effVerdict,
		CreatedAtUTC: ts,
	}
	if lh := strings.ToLower(strings.TrimSpace(opts.LedgerHead)); lh != "" {
		if !hex64Re.MatchString(lh) {
			return nil, &AttestationError{Msg: fmt.Sprintf("invalid --ledger-head sha256: %q", opts.LedgerHead)}
		}
		pred.LedgerHeadSHA256 = lh
	}

	stmt := InTotoStatement{
		Type:          InTotoStatementType,
		Subject:       subjects,
		PredicateType: SealedOpsPredicateType,
		Predicate:     pred,
	}
	rawJSON, err := json.MarshalIndent(stmt, "", "  ")
	if err != nil {
		return nil, err
	}
	rawJSON = append(rawJSON, '\n')

	outPath := opts.OutPath
	if outPath == "" {
		outPath = filepath.Join(opts.PacketDir, "ATTESTATION.json")
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(outPath)), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(outPath, rawJSON, 0o644); err != nil {
		return nil, err
	}

	var sigPtr *string
	if strings.TrimSpace(opts.SignKey) != "" {
		st, err := os.Stat(opts.SignKey)
		if err != nil || st.IsDir() {
			return nil, &AttestationError{Msg: "SSH signing key not found: " + opts.SignKey}
		}
		cmd := exec.Command("ssh-keygen", "-Y", "sign", "-f", opts.SignKey, "-n", SSHSignNamespace, outPath)
		var outBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &outBuf
		if err := cmd.Run(); err != nil {
			return nil, &AttestationError{Msg: fmt.Sprintf("ssh-keygen sign failed: %v (%s)", err, strings.TrimSpace(outBuf.String()))}
		}
		sigPath := outPath + ".sig"
		if st, err := os.Stat(sigPath); err != nil || st.IsDir() {
			return nil, &AttestationError{Msg: "expected signature file not produced: " + sigPath}
		}
		sigPtr = &sigPath
	}

	attSHA, err := HashFile(outPath, "sha256")
	if err != nil {
		return nil, err
	}
	return &AttestResult{
		Packet:            opts.PacketDir,
		Attestation:       outPath,
		AttestationSHA256: attSHA,
		Signature:         sigPtr,
		Signed:            sigPtr != nil,
		Subjects:          len(subjects),
		Writer:            effWriter,
		Reviewer:          effReviewer,
		Verdict:           effVerdict,
	}, nil
}

// AttestationVerifyInfo summarizes SSH attestation verification in VerifyReport.
type AttestationVerifyInfo struct {
	Path             string `json:"path"`
	Signature        string `json:"signature"`
	Signer           string `json:"signer"`
	SignatureOK      bool   `json:"signature_ok"`
	SubjectsVerified int    `json:"subjects_verified"`
}

// VerifyAttestation verifies an OpenSSH-signed in-toto Statement v1 against packet files.
func VerifyAttestation(packetDir, requireSigner, allowedSigners, attestationPath, requireVerdict string) (*AttestationVerifyInfo, []string) {
	attPath := attestationPath
	if attPath == "" {
		attPath = filepath.Join(packetDir, "ATTESTATION.json")
	}
	sigPath := attPath + ".sig"
	info := &AttestationVerifyInfo{
		Path:      attPath,
		Signature: sigPath,
		Signer:    requireSigner,
	}
	var problems []string

	if strings.TrimSpace(allowedSigners) == "" {
		problems = append(problems, "--allowed-signers is required when --require-signer is set")
		return info, problems
	}
	if st, err := os.Stat(allowedSigners); err != nil || st.IsDir() {
		problems = append(problems, "allowed-signers file not found: "+allowedSigners)
		return info, problems
	}
	if st, err := os.Stat(attPath); err != nil || st.IsDir() {
		problems = append(problems, "attestation file not found: "+attPath)
		return info, problems
	}
	if st, err := os.Stat(sigPath); err != nil || st.IsDir() {
		problems = append(problems, "attestation signature file not found: "+sigPath)
		return info, problems
	}

	attBytes, err := os.ReadFile(attPath)
	if err != nil {
		problems = append(problems, "cannot read attestation: "+err.Error())
		return info, problems
	}

	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowedSigners, "-I", requireSigner, "-n", SSHSignNamespace, "-s", sigPath)
	cmd.Stdin = bytes.NewReader(attBytes)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Run(); err != nil {
		problems = append(problems, fmt.Sprintf("SSH signature verification failed for signer %q: %s", requireSigner, strings.TrimSpace(outBuf.String())))
	} else {
		info.SignatureOK = true
	}

	var stmt InTotoStatement
	if err := json.Unmarshal(attBytes, &stmt); err != nil {
		problems = append(problems, "attestation JSON is invalid: "+err.Error())
		return info, problems
	}
	if stmt.Type != InTotoStatementType {
		problems = append(problems, fmt.Sprintf("unexpected attestation _type: %q", stmt.Type))
	}
	if stmt.PredicateType != SealedOpsPredicateType {
		problems = append(problems, fmt.Sprintf("unexpected attestation predicateType: %q", stmt.PredicateType))
	}
	if len(stmt.Subject) == 0 {
		problems = append(problems, "attestation subject list is missing or empty")
		return info, problems
	}

	subjectNames := make(map[string]bool)
	verifiedCount := 0
	for _, item := range stmt.Subject {
		name := item.Name
		if name == "" || strings.HasPrefix(name, "/") || hasParentTraversal(name) {
			problems = append(problems, fmt.Sprintf("attestation subject has unsafe name: %q", name))
			continue
		}
		expSHA := item.Digest["sha256"]
		if !hex64AnyRe.MatchString(expSHA) {
			problems = append(problems, fmt.Sprintf("attestation subject %q has invalid sha256 digest", name))
			continue
		}
		subjectNames[name] = true
		target := filepath.Join(packetDir, filepath.FromSlash(name))
		st, err := os.Stat(target)
		if err != nil || st.IsDir() {
			problems = append(problems, "attested subject missing from packet: "+name)
			continue
		}
		actual, err := HashFile(target, "sha256")
		if err != nil {
			problems = append(problems, fmt.Sprintf("error hashing attested subject %s: %v", name, err))
			continue
		}
		if actual != strings.ToLower(expSHA) {
			problems = append(problems, "attested subject sha256 mismatch: "+name)
		} else {
			verifiedCount++
		}
	}
	if !subjectNames["SHA256SUMS"] {
		problems = append(problems, "attestation subject must include SHA256SUMS")
	}
	if strings.TrimSpace(requireVerdict) != "" {
		expV := strings.ToUpper(strings.TrimSpace(requireVerdict))
		if strings.ToUpper(strings.TrimSpace(stmt.Predicate.Verdict)) != expV {
			problems = append(problems, fmt.Sprintf("attestation verdict mismatch: expected %s, got %q", expV, stmt.Predicate.Verdict))
		}
	}
	info.SubjectsVerified = verifiedCount
	return info, problems
}

func hasParentTraversal(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}
