package ops

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const chunkSize = 1 << 20 // 1 MiB streaming buffer

var nonManifestRequired = []string{"CLAIM", "PREREG.md", "METRICS.json", "RESULT.md", "REVIEW.md"}

var attestationSidecars = map[string]bool{
	"ATTESTATION.json":     true,
	"ATTESTATION.json.sig": true,
}

var textSuffixes = map[string]bool{
	".md": true, ".json": true, ".txt": true, ".csv": true,
	".tsv": true, ".yaml": true, ".yml": true, ".toml": true, "": true,
}

var strayNames = map[string]bool{
	".DS_Store": true,
	"Thumbs.db": true,
}

var straySuffixes = []string{".pyc", ".pyo", ".tmp", ".swp", "~"}

// ManifestName returns SHA256SUMS or MD5SUMS for the algorithm.
func ManifestName(algo string) (string, int, error) {
	switch strings.ToLower(algo) {
	case "", "sha256":
		return "SHA256SUMS", 64, nil
	case "md5":
		return "MD5SUMS", 32, nil
	default:
		return "", 0, fmt.Errorf("unsupported algorithm %q; expected 'sha256' or 'md5'", algo)
	}
}

func newHash(algo string) (hash.Hash, error) {
	switch strings.ToLower(algo) {
	case "", "sha256":
		return sha256.New(), nil
	case "md5":
		return md5.New(), nil
	default:
		return nil, fmt.Errorf("unsupported algorithm %q", algo)
	}
}

// HashFile streams a file in 1 MiB chunks and returns its lowercase hex digest.
func HashFile(path, algo string) (string, error) {
	h, err := newHash(algo)
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	buf := make([]byte, chunkSize)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CountCRBytes counts 0x0d bytes in path by streaming in 1 MiB chunks.
func CountCRBytes(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, chunkSize)
	total := 0
	for {
		n, err := f.Read(buf)
		if n > 0 {
			total += bytes.Count(buf[:n], []byte{'\r'})
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// NormalizeLFFile converts CRLF/CR to LF in streaming 1 MiB chunks.
func NormalizeLFFile(path string) (bool, error) {
	n, err := CountCRBytes(path)
	if err != nil || n == 0 {
		return false, err
	}
	tmpPath := path + ".lf.tmp"
	src, err := os.Open(path)
	if err != nil {
		return false, err
	}
	dst, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		_ = src.Close()
		return false, err
	}
	buf := make([]byte, chunkSize)
	pendingCR := false
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			chunk := buf[:nr]
			if pendingCR {
				if chunk[0] == '\n' {
					chunk = chunk[1:]
				}
				if _, werr := dst.Write([]byte{'\n'}); werr != nil {
					_ = src.Close()
					_ = dst.Close()
					_ = os.Remove(tmpPath)
					return false, werr
				}
				pendingCR = false
			}
			if len(chunk) > 0 && chunk[len(chunk)-1] == '\r' {
				pendingCR = true
				chunk = chunk[:len(chunk)-1]
			}
			chunk = bytes.ReplaceAll(chunk, []byte("\r\n"), []byte("\n"))
			chunk = bytes.ReplaceAll(chunk, []byte("\r"), []byte("\n"))
			if len(chunk) > 0 {
				if _, werr := dst.Write(chunk); werr != nil {
					_ = src.Close()
					_ = dst.Close()
					_ = os.Remove(tmpPath)
					return false, werr
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = src.Close()
			_ = dst.Close()
			_ = os.Remove(tmpPath)
			return false, rerr
		}
	}
	if pendingCR {
		if _, werr := dst.Write([]byte{'\n'}); werr != nil {
			_ = src.Close()
			_ = dst.Close()
			_ = os.Remove(tmpPath)
			return false, werr
		}
	}
	_ = src.Close()
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmpPath)
		return false, err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	return true, nil
}

func isStray(rel string) bool {
	parts := strings.Split(rel, "/")
	for _, p := range parts {
		if p == "__pycache__" {
			return true
		}
	}
	name := parts[len(parts)-1]
	if strayNames[name] || strings.HasPrefix(name, "._") {
		return true
	}
	for _, suf := range straySuffixes {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	return false
}

func isText(rel string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	return textSuffixes[ext]
}

func walkPacketFiles(root string) ([]string, []string, error) {
	var files []string
	var problems []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		relPosix := filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			problems = append(problems, "symlink not allowed: "+relPosix)
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == "__pycache__" {
				problems = append(problems, "stray build artifact directory: "+relPosix)
			}
			return nil
		}
		files = append(files, relPosix)
		return nil
	})
	sort.Strings(files)
	return files, problems, err
}

func parseManifest(data []byte, algo string) (map[string]string, []string) {
	mname, hexLen, _ := ManifestName(algo)
	lineRe := regexp.MustCompile(fmt.Sprintf("^([0-9a-f]{%d})  (.+)$", hexLen))
	entries := make(map[string]string)
	var problems []string

	if cr := bytes.Count(data, []byte{'\r'}); cr > 0 {
		problems = append(problems, fmt.Sprintf("manifest contains %d CR byte(s); LF-only required", cr))
	}
	if !utf8.Valid(data) {
		return entries, append(problems, "manifest is not valid UTF-8")
	}
	text := string(data)
	if text != "" && !strings.HasSuffix(text, "\n") {
		problems = append(problems, "manifest does not end with a newline")
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r", ""), "\n")
	for i, line := range lines {
		if line == "" {
			continue
		}
		lineno := i + 1
		m := lineRe.FindStringSubmatch(line)
		if m == nil {
			problems = append(problems, fmt.Sprintf("manifest line %d is malformed", lineno))
			continue
		}
		digest, rel := m[1], m[2]
		unsafe := strings.HasPrefix(rel, "/")
		if !unsafe {
			for _, seg := range strings.Split(rel, "/") {
				if seg == ".." {
					unsafe = true
					break
				}
			}
		}
		if unsafe {
			problems = append(problems, fmt.Sprintf("manifest line %d has unsafe path: %s", lineno, rel))
			continue
		}
		if rel == mname {
			problems = append(problems, "manifest must not list itself")
			continue
		}
		if _, dup := entries[rel]; dup {
			problems = append(problems, fmt.Sprintf("manifest lists %s more than once", rel))
			continue
		}
		entries[rel] = digest
	}
	return entries, problems
}

func loadPinned(spec string) (map[string]string, error) {
	base, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	var raw []byte
	trimmed := strings.TrimSpace(spec)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		raw = []byte(trimmed)
	} else {
		abs, err := filepath.Abs(spec)
		if err != nil {
			return nil, err
		}
		base = filepath.Dir(abs)
		raw, err = os.ReadFile(abs)
		if err != nil {
			return nil, err
		}
	}
	var anyData any
	if err := json.Unmarshal(raw, &anyData); err != nil {
		return nil, err
	}
	if obj, ok := anyData.(map[string]any); ok {
		if f, hasFiles := obj["files"]; hasFiles {
			if b, hasBase := obj["base"].(string); hasBase && b != "" {
				if filepath.IsAbs(b) {
					base = b
				} else {
					base = filepath.Join(base, b)
				}
			}
			anyData = f
		}
	}
	out := make(map[string]string)
	switch v := anyData.(type) {
	case map[string]any:
		for k, val := range v {
			s, ok := val.(string)
			if !ok {
				return nil, fmt.Errorf("pinned hash for %s must be a string", k)
			}
			full := k
			if !filepath.IsAbs(full) {
				full = filepath.Join(base, k)
			}
			out[full] = strings.ToLower(s)
		}
	case []any:
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("pinned input list entry must be an object")
			}
			p, _ := m["path"].(string)
			digest := ""
			for _, key := range []string{"sha256", "hash", "md5"} {
				if d, ok := m[key].(string); ok && d != "" {
					digest = d
					break
				}
			}
			if p == "" || digest == "" {
				return nil, fmt.Errorf("pinned input entry missing path or hash")
			}
			full := p
			if !filepath.IsAbs(full) {
				full = filepath.Join(base, p)
			}
			out[full] = strings.ToLower(digest)
		}
	default:
		return nil, fmt.Errorf("pinned inputs must be a JSON object or list")
	}
	return out, nil
}

func parseExtCaps(caps []string) (map[string]int, error) {
	out := make(map[string]int)
	for _, capStr := range caps {
		idx := strings.LastIndex(capStr, "=")
		if idx < 0 {
			return nil, fmt.Errorf("bad --max-ext value %q; expected .ext=N", capStr)
		}
		ext := capStr[:idx]
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		n, err := strconv.Atoi(capStr[idx+1:])
		if err != nil {
			return nil, fmt.Errorf("bad --max-ext value %q: %w", capStr, err)
		}
		out[strings.ToLower(ext)] = n
	}
	return out, nil
}

// SealResult is returned by SealPacket.
type SealResult struct {
	Packet          string   `json:"packet"`
	Algo            string   `json:"algo"`
	Manifest        string   `json:"manifest"`
	Files           int      `json:"files"`
	ManifestHash    string   `json:"manifest_hash"`
	NormalizedFiles []string `json:"normalized_files"`
}

// SealPacket writes an LF-only SHA256SUMS (or MD5SUMS) manifest.
func SealPacket(packetDir, algo string, normalizeLF, force bool) (*SealResult, error) {
	if algo == "" {
		algo = "sha256"
	}
	algo = strings.ToLower(algo)
	mname, _, err := ManifestName(algo)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(packetDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("packet directory not found: %s", packetDir)
	}
	manifestPath := filepath.Join(packetDir, mname)
	if _, err := os.Stat(manifestPath); err == nil && !force {
		return nil, fmt.Errorf("packet already sealed (%s exists); sealed packets are immutable. Write a new versioned packet instead, or pass --force only for an unsealed draft", mname)
	}
	allFiles, problems, err := walkPacketFiles(packetDir)
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool)
	var files []string
	for _, f := range allFiles {
		if f == mname {
			continue
		}
		files = append(files, f)
		present[f] = true
	}
	var missing []string
	for _, req := range nonManifestRequired {
		if !present[req] {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("cannot seal; missing required file(s): %s", strings.Join(missing, ", "))
	}
	var strayList []string
	for _, f := range files {
		if isStray(f) {
			strayList = append(strayList, "stray artifact: "+f)
		}
	}
	if len(strayList) > 0 || len(problems) > 0 {
		all := append(problems, strayList...)
		return nil, fmt.Errorf("cannot seal; %s", strings.Join(all, "; "))
	}

	normalized := []string{}
	var crFiles []string
	for _, rel := range files {
		if isText(rel) {
			full := filepath.Join(packetDir, filepath.FromSlash(rel))
			n, err := CountCRBytes(full)
			if err != nil {
				return nil, err
			}
			if n > 0 {
				if normalizeLF {
					if _, err := NormalizeLFFile(full); err != nil {
						return nil, err
					}
					normalized = append(normalized, rel)
				} else {
					crFiles = append(crFiles, fmt.Sprintf("%s (%d CR byte(s))", rel, n))
				}
			}
		}
	}
	if len(crFiles) > 0 {
		return nil, fmt.Errorf("cannot seal; CR bytes found in text file(s): %s (LF-only required; hint: pass --normalize-lf to convert CRLF to LF before sealing)", strings.Join(crFiles, ", "))
	}

	var buf bytes.Buffer
	for _, rel := range files {
		full := filepath.Join(packetDir, filepath.FromSlash(rel))
		digest, err := HashFile(full, algo)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&buf, "%s  %s\n", digest, rel)
	}
	data := buf.Bytes()
	f, err := os.OpenFile(manifestPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	h, _ := newHash(algo)
	h.Write(data)
	return &SealResult{
		Packet:          packetDir,
		Algo:            algo,
		Manifest:        mname,
		Files:           len(files),
		ManifestHash:    hex.EncodeToString(h.Sum(nil)),
		NormalizedFiles: normalized,
	}, nil
}

// PinnedInputReport describes one pinned input verification result.
type PinnedInputReport struct {
	Path     string  `json:"path"`
	Algo     string  `json:"algo"`
	Expected string  `json:"expected"`
	Actual   *string `json:"actual"`
	Status   string  `json:"status"`
}

// ReviewBindingReport summarizes REVIEW.md verdict and hash binding checks.
type ReviewBindingReport struct {
	ExpectedVerdict string          `json:"expected_verdict"`
	ActualVerdict   string          `json:"actual_verdict"`
	HashesChecked   map[string]bool `json:"hashes_checked"`
}

// VerifyOptions configures VerifyPacketWithOptions.
type VerifyOptions struct {
	Algo              string
	RequireReviewOnly bool
	RequireVerdict    string
	RequireSigner     string
	AllowedSigners    string
	AttestationPath   string
	RequireDefend     bool
	RequireSynthesis  bool
	PinnedInputs      string
	MaxExt            []string
}

// VerifyReport is returned by VerifyPacket.
type VerifyReport struct {
	Packet             string                 `json:"packet"`
	Algo               string                 `json:"algo"`
	Manifest           string                 `json:"manifest"`
	OK                 bool                   `json:"ok"`
	Problems           []string               `json:"problems"`
	Checksums          string                 `json:"checksums"`
	Unlisted           []string               `json:"unlisted"`
	Missing            []string               `json:"missing"`
	Stray              []string               `json:"stray"`
	CRBytes            int                    `json:"cr_bytes"`
	PinnedInputs       []PinnedInputReport    `json:"pinned_inputs"`
	ReviewOnlyHeaderIn []string               `json:"review_only_header_in,omitempty"`
	ReviewBinding      *ReviewBindingReport   `json:"review_binding,omitempty"`
	Attestation        *AttestationVerifyInfo `json:"attestation,omitempty"`
	DefendBinding      *DefendReport          `json:"defend_binding,omitempty"`
	SynthesisBinding   *SynthesisReport       `json:"synthesis_binding,omitempty"`
}

// VerifyPacket performs strictly read-only, streaming verification of a packet.
func VerifyPacket(packetDir, algo string, requireReviewOnly bool, pinnedInputs string, maxExt []string) (*VerifyReport, error) {
	return VerifyPacketWithOptions(packetDir, VerifyOptions{
		Algo:              algo,
		RequireReviewOnly: requireReviewOnly,
		PinnedInputs:      pinnedInputs,
		MaxExt:            maxExt,
	})
}

func verifyReviewBinding(packetDir string, present map[string]bool, requireVerdict string) (*ReviewBindingReport, []string) {
	expV := strings.ToUpper(strings.TrimSpace(requireVerdict))
	info := &ReviewBindingReport{
		ExpectedVerdict: expV,
		HashesChecked:   map[string]bool{},
	}
	var problems []string
	if !present["REVIEW.md"] {
		problems = append(problems, "cannot check --require-verdict: REVIEW.md missing")
		return info, problems
	}
	raw, err := os.ReadFile(filepath.Join(packetDir, "REVIEW.md"))
	if err != nil {
		problems = append(problems, "cannot read REVIEW.md: "+err.Error())
		return info, problems
	}
	meta := ParseReviewMetadata(string(raw))
	info.ActualVerdict = meta.Verdict
	if meta.Verdict == "" {
		problems = append(problems, "REVIEW.md missing VERDICT: line")
	} else if meta.Verdict != expV {
		problems = append(problems, fmt.Sprintf("REVIEW.md verdict mismatch: expected %s, got %s", expV, meta.Verdict))
	}
	if meta.MetricsSHA256 != "" {
		if !present["METRICS.json"] {
			problems = append(problems, "REVIEW.md records METRICS_SHA256 but METRICS.json is missing")
		} else if actual, err := HashFile(filepath.Join(packetDir, "METRICS.json"), "sha256"); err != nil {
			problems = append(problems, "error hashing METRICS.json: "+err.Error())
		} else {
			ok := actual == meta.MetricsSHA256
			info.HashesChecked["METRICS.json"] = ok
			if !ok {
				problems = append(problems, fmt.Sprintf("REVIEW.md METRICS_SHA256 mismatch: recorded %s, actual %s", meta.MetricsSHA256, actual))
			}
		}
	}
	if meta.PreregSHA256 != "" {
		if !present["PREREG.md"] {
			problems = append(problems, "REVIEW.md records PREREG_SHA256 but PREREG.md is missing")
		} else if actual, err := HashFile(filepath.Join(packetDir, "PREREG.md"), "sha256"); err != nil {
			problems = append(problems, "error hashing PREREG.md: "+err.Error())
		} else {
			ok := actual == meta.PreregSHA256
			info.HashesChecked["PREREG.md"] = ok
			if !ok {
				problems = append(problems, fmt.Sprintf("REVIEW.md PREREG_SHA256 mismatch: recorded %s, actual %s", meta.PreregSHA256, actual))
			}
		}
	}
	if meta.GatesSHA256 != "" {
		if present["gates.json"] {
			if actual, err := HashFile(filepath.Join(packetDir, "gates.json"), "sha256"); err != nil {
				problems = append(problems, "error hashing gates.json: "+err.Error())
			} else {
				ok := actual == meta.GatesSHA256
				info.HashesChecked["gates.json"] = ok
				if !ok {
					problems = append(problems, fmt.Sprintf("REVIEW.md GATES_SHA256 mismatch against gates.json: recorded %s, actual %s", meta.GatesSHA256, actual))
				}
			}
		} else if present["PREREG.md"] {
			pb, _ := os.ReadFile(filepath.Join(packetDir, "PREREG.md"))
			pt := string(pb)
			if strings.Contains(pt, "```json-gates") || strings.Contains(pt, "gates_json:") {
				if actual, err := HashFile(filepath.Join(packetDir, "PREREG.md"), "sha256"); err != nil {
					problems = append(problems, "error hashing PREREG.md: "+err.Error())
				} else {
					ok := actual == meta.GatesSHA256
					info.HashesChecked["GATES(PREREG.md)"] = ok
					if !ok {
						problems = append(problems, fmt.Sprintf("REVIEW.md GATES_SHA256 mismatch against PREREG.md: recorded %s, actual %s", meta.GatesSHA256, actual))
					}
				}
			}
		}
	}
	return info, problems
}

// VerifyPacketWithOptions performs strictly read-only, streaming verification with full v0.3.0 checks.
func VerifyPacketWithOptions(packetDir string, opts VerifyOptions) (*VerifyReport, error) {
	algo := opts.Algo
	requireReviewOnly := opts.RequireReviewOnly
	pinnedInputs := opts.PinnedInputs
	maxExt := opts.MaxExt
	if algo == "" {
		algo = "sha256"
	}
	algo = strings.ToLower(algo)
	mname, _, err := ManifestName(algo)
	if err != nil {
		return nil, err
	}
	caps, err := parseExtCaps(maxExt)
	if err != nil {
		return nil, err
	}
	rep := &VerifyReport{
		Packet:       packetDir,
		Algo:         algo,
		Manifest:     mname,
		OK:           false,
		Problems:     []string{},
		Checksums:    "0/0",
		Unlisted:     []string{},
		Missing:      []string{},
		Stray:        []string{},
		PinnedInputs: []PinnedInputReport{},
	}
	info, err := os.Stat(packetDir)
	if err != nil || !info.IsDir() {
		rep.Problems = append(rep.Problems, "packet directory not found: "+packetDir)
		return rep, nil
	}

	files, walkProblems, err := walkPacketFiles(packetDir)
	if err != nil {
		return nil, err
	}
	rep.Problems = append(rep.Problems, walkProblems...)
	present := make(map[string]bool)
	for _, f := range files {
		present[f] = true
	}

	for _, req := range append(append([]string{}, nonManifestRequired...), mname) {
		if !present[req] {
			rep.Problems = append(rep.Problems, "required file missing: "+req)
		}
	}

	for _, f := range files {
		if isStray(f) {
			rep.Stray = append(rep.Stray, f)
			rep.Problems = append(rep.Problems, "stray build/OS artifact: "+f)
		}
	}

	crTotal := 0
	for _, rel := range files {
		if rel == "ATTESTATION.json.sig" {
			continue
		}
		if rel == mname || isText(rel) {
			n, err := CountCRBytes(filepath.Join(packetDir, filepath.FromSlash(rel)))
			if err != nil {
				rep.Problems = append(rep.Problems, fmt.Sprintf("error reading %s: %v", rel, err))
				continue
			}
			if n > 0 {
				crTotal += n
				rep.Problems = append(rep.Problems, fmt.Sprintf("CR bytes in %s: %d (LF-only required)", rel, n))
			}
		}
	}
	rep.CRBytes = crTotal

	if present[mname] {
		mdata, err := os.ReadFile(filepath.Join(packetDir, mname))
		if err != nil {
			rep.Problems = append(rep.Problems, "cannot read manifest: "+err.Error())
		} else {
			entries, mproblems := parseManifest(mdata, algo)
			rep.Problems = append(rep.Problems, mproblems...)
			for _, f := range files {
				if f == mname || attestationSidecars[f] {
					continue
				}
				if _, ok := entries[f]; !ok {
					rep.Unlisted = append(rep.Unlisted, f)
					rep.Problems = append(rep.Problems, "unlisted file: "+f)
				}
			}
			listedKeys := make([]string, 0, len(entries))
			for k := range entries {
				listedKeys = append(listedKeys, k)
			}
			sort.Strings(listedKeys)
			matched := 0
			for _, rel := range listedKeys {
				if !present[rel] {
					rep.Missing = append(rep.Missing, rel)
					rep.Problems = append(rep.Problems, "listed file missing: "+rel)
					continue
				}
				actual, err := HashFile(filepath.Join(packetDir, filepath.FromSlash(rel)), algo)
				if err != nil {
					rep.Problems = append(rep.Problems, fmt.Sprintf("error hashing %s: %v", rel, err))
					continue
				}
				if actual == entries[rel] {
					matched++
				} else {
					rep.Problems = append(rep.Problems, "checksum mismatch: "+rel)
				}
			}
			rep.Checksums = fmt.Sprintf("%d/%d", matched, len(entries))
			if len(entries) == 0 {
				rep.Problems = append(rep.Problems, "manifest lists no files")
			}
		}
	}

	for ext, limit := range caps {
		count := 0
		for _, f := range files {
			if strings.HasSuffix(strings.ToLower(f), ext) {
				count++
			}
		}
		if count > limit {
			rep.Problems = append(rep.Problems, fmt.Sprintf("extension cap exceeded: %s count %d > %d", ext, count, limit))
		}
	}

	if requireReviewOnly {
		carriers := []string{"CLAIM", "RESULT.md", "REVIEW.md"}
		foundSet := make(map[string]bool)
		var found []string
		for _, c := range carriers {
			if !present[c] {
				continue
			}
			data, err := os.ReadFile(filepath.Join(packetDir, c))
			if err == nil && strings.Contains(string(data), ReviewOnlyHeader) {
				found = append(found, c)
				foundSet[c] = true
			}
		}
		rep.ReviewOnlyHeaderIn = found
		if len(found) == 0 {
			rep.Problems = append(rep.Problems, "required non-promotion header missing: "+ReviewOnlyHeader)
		}
		for _, req := range []string{"RESULT.md", "REVIEW.md"} {
			if present[req] && !foundSet[req] {
				rep.Problems = append(rep.Problems, "non-promotion header missing from "+req)
			}
		}
	}

	if strings.TrimSpace(opts.RequireVerdict) != "" {
		rb, rprobs := verifyReviewBinding(packetDir, present, opts.RequireVerdict)
		rep.ReviewBinding = rb
		rep.Problems = append(rep.Problems, rprobs...)
	}

	if strings.TrimSpace(opts.RequireSigner) != "" {
		attInfo, aprobs := VerifyAttestation(packetDir, opts.RequireSigner, opts.AllowedSigners, opts.AttestationPath, opts.RequireVerdict)
		rep.Attestation = attInfo
		rep.Problems = append(rep.Problems, aprobs...)
	}

	if opts.RequireDefend {
		drep, derr := CheckDefend(DefendOptions{PacketDir: packetDir})
		if derr != nil {
			drep = &DefendReport{
				EvidenceChecked: map[string]bool{},
				Findings:        DefendFindings{UnresolvedIDs: []string{}},
				HashesChecked: map[string]bool{
					"ATTACK":            false,
					"METRICS.json":      false,
					"PREREG.md":         false,
					"evidence_bindings": false,
				},
				Identities: DefendIdentities{},
				OK:         false,
				Problems:   []string{derr.Error()},
				Verdict:    "",
			}
		}
		rep.DefendBinding = drep
		if !drep.OK {
			for _, prob := range drep.Problems {
				rep.Problems = append(rep.Problems, "defend-check: "+prob)
			}
		}
	}

	if opts.RequireSynthesis {
		srep, serr := CheckSynthesis(SynthesisOptions{PacketDir: packetDir})
		if serr != nil {
			srep = &SynthesisReport{
				HashesChecked: map[string]bool{},
				Identities:    SynthesisIdentities{},
				Ok:            false,
				ParseStatus:   "",
				ProbesVerdict: "",
				Problems:      []string{serr.Error()},
				RetriesCount:  0,
				Triggers:      []string{},
				Verdict:       "",
			}
		}
		rep.SynthesisBinding = srep
		if !srep.Ok {
			for _, prob := range srep.Problems {
				rep.Problems = append(rep.Problems, "synthesis-check: "+prob)
			}
		}
	}

	if pinnedInputs != "" {
		pinned, err := loadPinned(pinnedInputs)
		if err != nil {
			rep.Problems = append(rep.Problems, "cannot load pinned inputs: "+err.Error())
		} else if len(pinned) == 0 {
			rep.Problems = append(rep.Problems, "pinned inputs list is empty")
		} else {
			paths := make([]string, 0, len(pinned))
			for p := range pinned {
				paths = append(paths, p)
			}
			sort.Strings(paths)
			for _, p := range paths {
				expected := pinned[p]
				pinAlgo := algo
				if len(expected) == 64 {
					pinAlgo = "sha256"
				} else if len(expected) == 32 {
					pinAlgo = "md5"
				}
				st, serr := os.Stat(p)
				if serr != nil || st.IsDir() {
					rep.PinnedInputs = append(rep.PinnedInputs, PinnedInputReport{
						Path: p, Algo: pinAlgo, Expected: expected, Actual: nil, Status: "MISSING",
					})
					rep.Problems = append(rep.Problems, "pinned input missing: "+p)
					continue
				}
				actual, herr := HashFile(p, pinAlgo)
				if herr != nil {
					rep.Problems = append(rep.Problems, fmt.Sprintf("error hashing pinned input %s: %v", p, herr))
					continue
				}
				status := "MUTATED"
				if actual == expected {
					status = "UNCHANGED"
				} else {
					rep.Problems = append(rep.Problems, "pinned input mutated: "+p)
				}
				act := actual
				rep.PinnedInputs = append(rep.PinnedInputs, PinnedInputReport{
					Path: p, Algo: pinAlgo, Expected: expected, Actual: &act, Status: status,
				})
			}
		}
	}

	rep.OK = len(rep.Problems) == 0
	return rep, nil
}
