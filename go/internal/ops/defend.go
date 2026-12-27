package ops

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	attackIDRe  = regexp.MustCompile(`^ATTACK-[A-Za-z0-9._-]+$`)
	defendIDRe  = regexp.MustCompile(`^DEFEND-[A-Za-z0-9._-]+$`)
	findingIDRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	driveRe     = regexp.MustCompile(`^[A-Za-z]:`)

	severityRank = map[string]int{
		"critical": 4,
		"high":     3,
		"medium":   2,
		"low":      1,
	}
	validDispositions = map[string]bool{
		"mitigated":     true,
		"partial":       true,
		"accepted-risk": true,
		"wont-fix":      true,
		"deferred":      true,
	}
	validResidualRisks = map[string]bool{
		"none":     true,
		"low":      true,
		"medium":   true,
		"high":     true,
		"critical": true,
	}
	validVerdicts = map[string]bool{
		"MITIGATED":     true,
		"PARTIAL":       true,
		"ACCEPTED-RISK": true,
		"FAIL":          true,
	}
	placeholderIdentities = map[string]bool{
		"":        true,
		"unknown": true,
		"tbd":     true,
		"n/a":     true,
		"none":    true,
		"self":    true,
	}
	selfCitationNames = map[string]bool{
		"attack.md":   true,
		"defend.md":   true,
		"attack.json": true,
		"defend.json": true,
	}

	attackAllowedKeys = map[string]bool{
		"attack_id": true, "packet": true, "worker": true, "attacker": true,
		"metrics_sha256": true, "prereg_sha256": true, "timestamp": true,
		"findings": true, "notes": true,
	}
	attackRequiredKeys = []string{
		"attack_id", "packet", "worker", "attacker",
		"metrics_sha256", "prereg_sha256", "timestamp", "findings",
	}
	findingAllowedKeys = map[string]bool{
		"id": true, "severity": true, "target": true, "claim": true, "repro_cmd": true,
	}
	findingRequiredKeys = []string{"id", "severity", "target", "claim"}

	defendAllowedKeys = map[string]bool{
		"defend_id": true, "packet": true, "defender": true, "responds_to": true,
		"attack_sha256": true, "timestamp": true, "dispositions": true,
		"posture_updates": true, "evidence_bindings": true, "verdict": true, "notes": true,
	}
	defendRequiredKeys = []string{
		"defend_id", "packet", "defender", "responds_to",
		"attack_sha256", "timestamp", "dispositions", "verdict",
	}
	dispAllowedKeys = map[string]bool{
		"attack_id": true, "disposition": true, "evidence_type": true,
		"evidence_sha256": true, "evidence_location": true, "residual_risk": true,
		"steering_note": true, "approved_by": true, "approval_ref": true,
	}
	dispRequiredKeys = []string{"attack_id", "disposition", "evidence_type"}
)

// DefendOptions configures CheckDefend.
type DefendOptions struct {
	PacketDir                 string
	AttackPath                string
	DefendPath                string
	WorkerOverride            string
	HasWorkerOverride         bool
	FailOn                    string
	Strict                    bool
	AllowCriticalAcceptedRisk bool
}

// DefendIdentities reports the 3-way identity separation check.
type DefendIdentities struct {
	Attacker string `json:"attacker"`
	Defender string `json:"defender"`
	Distinct bool   `json:"distinct"`
	Worker   string `json:"worker"`
}

// DefendFindings reports blocking finding coverage counts.
type DefendFindings struct {
	Blocking      int      `json:"blocking"`
	Dispositioned int      `json:"dispositioned"`
	Total         int      `json:"total"`
	UnresolvedIDs []string `json:"unresolved_ids"`
}

// DefendReport is returned by CheckDefend.
type DefendReport struct {
	EvidenceChecked map[string]bool  `json:"evidence_checked"`
	Findings        DefendFindings   `json:"findings"`
	HashesChecked   map[string]bool  `json:"hashes_checked"`
	Identities      DefendIdentities `json:"identities"`
	OK              bool             `json:"ok"`
	Problems        []string         `json:"problems"`
	Verdict         string           `json:"verdict"`
}

func checkDupJSONValue(dec *json.Decoder, tok json.Token) error {
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("expected string object key")
			}
			if seen[key] {
				return fmt.Errorf("duplicate JSON key: %q", key)
			}
			seen[key] = true
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := checkDupJSONValue(dec, valTok); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != '}' {
			return fmt.Errorf("expected closing '}'")
		}
	case '[':
		for dec.More() {
			valTok, err := dec.Token()
			if err != nil {
				return err
			}
			if err := checkDupJSONValue(dec, valTok); err != nil {
				return err
			}
		}
		endTok, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := endTok.(json.Delim); !ok || d != ']' {
			return fmt.Errorf("expected closing ']'")
		}
	}
	return nil
}

func parseStrictJSONObject(text, label string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	firstTok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", label, err)
	}
	if d, ok := firstTok.(json.Delim); !ok || d != '{' {
		return nil, fmt.Errorf("%s: top-level JSON value must be an object", label)
	}
	if err := checkDupJSONValue(dec, firstTok); err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: unexpected trailing data after JSON object", label)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %w", label, err)
	}
	if obj == nil {
		return nil, fmt.Errorf("%s: top-level JSON value must be an object", label)
	}
	return obj, nil
}

func extractFencedBlock(text, tag, label string) (string, error) {
	var blocks []string
	lines := strings.Split(text, "\n")
	inBlock := false
	var cur []string
	openMarker := "```" + tag
	for _, line := range lines {
		stripped := strings.TrimRight(line, " \t")
		if !inBlock {
			if stripped == openMarker {
				inBlock = true
				cur = nil
			}
		} else {
			if stripped == "```" {
				blocks = append(blocks, strings.Join(cur, "\n"))
				inBlock = false
				cur = nil
			} else {
				cur = append(cur, line)
			}
		}
	}
	if inBlock {
		return "", fmt.Errorf("%s: unclosed ```%s fenced block", label, tag)
	}
	if len(blocks) == 0 {
		return "", fmt.Errorf("%s: missing ```%s fenced JSON block", label, tag)
	}
	if len(blocks) > 1 {
		return "", fmt.Errorf("%s: multiple ```%s fenced JSON blocks found (%d)", label, tag, len(blocks))
	}
	return blocks[0], nil
}

func loadDefendRecord(path, fenceTag, label string) (map[string]any, []byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("%s not found: %s (%w)", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s must be a regular non-symlink file: %s", label, path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read %s: %s (%w)", label, path, err)
	}
	if bytes.IndexByte(raw, '\r') >= 0 {
		return nil, nil, fmt.Errorf("%s contains CR bytes (LF-only required): %s", label, path)
	}
	if !utf8.Valid(raw) {
		return nil, nil, fmt.Errorf("%s is not valid UTF-8: %s", label, path)
	}
	text := string(raw)
	jsonText := text
	if strings.ToLower(filepath.Ext(path)) != ".json" {
		jsonText, err = extractFencedBlock(text, fenceTag, label)
		if err != nil {
			return nil, nil, err
		}
	}
	data, err := parseStrictJSONObject(jsonText, label)
	if err != nil {
		return nil, nil, err
	}
	return data, raw, nil
}

func resolvePacketFile(packetRoot, rel string) (string, string) {
	if strings.TrimSpace(rel) == "" {
		return "", "empty path"
	}
	if strings.IndexByte(rel, 0) >= 0 {
		return "", "path contains NUL byte"
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") || driveRe.MatchString(rel) {
		return "", fmt.Sprintf("absolute path not allowed: %s", rel)
	}
	normalized := strings.ReplaceAll(rel, "\\", "/")
	rawParts := strings.Split(normalized, "/")
	var cleanParts []string
	for _, p := range rawParts {
		if p == ".." {
			return "", fmt.Sprintf("path traversal ('..') not allowed: %s", rel)
		}
		if p != "" && p != "." {
			cleanParts = append(cleanParts, p)
		}
	}
	if len(cleanParts) == 0 {
		return "", fmt.Sprintf("invalid relative path: %s", rel)
	}

	cur := packetRoot
	for _, part := range cleanParts {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		if err != nil {
			return "", fmt.Sprintf("file not found: %s", rel)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Sprintf("symlink not allowed: %s", rel)
		}
	}
	stFinal, err := os.Lstat(cur)
	if err != nil {
		return "", fmt.Sprintf("file not found: %s", rel)
	}
	if !stFinal.Mode().IsRegular() {
		return "", fmt.Sprintf("not a regular file: %s", rel)
	}

	rootReal, err := filepath.EvalSymlinks(packetRoot)
	if err != nil {
		return "", fmt.Sprintf("path escapes packet root: %s", rel)
	}
	rootReal, err = filepath.Abs(rootReal)
	if err != nil {
		return "", fmt.Sprintf("path escapes packet root: %s", rel)
	}
	targetReal, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", fmt.Sprintf("path escapes packet root: %s", rel)
	}
	targetReal, err = filepath.Abs(targetReal)
	if err != nil {
		return "", fmt.Sprintf("path escapes packet root: %s", rel)
	}
	relCheck, err := filepath.Rel(rootReal, targetReal)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", fmt.Sprintf("path escapes packet root: %s", rel)
	}
	return targetReal, ""
}

func isRemoteURL(loc string) bool {
	low := strings.ToLower(strings.TrimSpace(loc))
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func validateAttackSchema(data map[string]any, problems *[]string) (*time.Time, map[string]map[string]any, []map[string]any) {
	for _, k := range sortedMapKeys(data) {
		if !attackAllowedKeys[k] {
			*problems = append(*problems, fmt.Sprintf("attack schema: unknown field '%s'", k))
		}
	}
	for _, req := range attackRequiredKeys {
		if _, ok := data[req]; !ok {
			*problems = append(*problems, fmt.Sprintf("attack schema: missing required field '%s'", req))
		}
	}

	if v, ok := data["attack_id"]; ok {
		s, isStr := v.(string)
		if !isStr || !attackIDRe.MatchString(s) {
			*problems = append(*problems, "attack schema: attack_id must match ^ATTACK-[A-Za-z0-9._-]+$")
		}
	}
	if v, ok := data["packet"]; ok {
		if _, isStr := v.(string); !isStr {
			*problems = append(*problems, "attack schema: packet must be a string")
		}
	}
	for _, role := range []string{"worker", "attacker"} {
		if v, ok := data[role]; ok {
			s, isStr := v.(string)
			if !isStr || len(s) < 1 {
				*problems = append(*problems, fmt.Sprintf("attack schema: %s must be a non-empty string", role))
			}
		}
	}
	for _, hfield := range []string{"metrics_sha256", "prereg_sha256"} {
		if v, ok := data[hfield]; ok {
			s, isStr := v.(string)
			if !isStr || !sha256HexRe.MatchString(s) {
				*problems = append(*problems, fmt.Sprintf("attack schema: %s must be 64 lowercase hex characters", hfield))
			}
		}
	}
	var attackDT *time.Time
	if v, ok := data["timestamp"]; ok {
		s, isStr := v.(string)
		if !isStr {
			*problems = append(*problems, "attack schema: timestamp must be valid UTC RFC3339 ending in Z")
		} else if t, err := ValidateTimestamp(s); err != nil {
			*problems = append(*problems, "attack schema: timestamp must be valid UTC RFC3339 ending in Z")
		} else {
			attackDT = &t
		}
	}
	if v, ok := data["notes"]; ok {
		if _, isStr := v.(string); !isStr {
			*problems = append(*problems, "attack schema: notes must be a string")
		}
	}

	findingsByID := make(map[string]map[string]any)
	var validFindings []map[string]any
	if v, ok := data["findings"]; ok {
		arr, isArr := v.([]any)
		if !isArr {
			*problems = append(*problems, "attack schema: findings must be an array")
		} else {
			for idx, rawItem := range arr {
				item, isObj := rawItem.(map[string]any)
				if !isObj || item == nil {
					*problems = append(*problems, fmt.Sprintf("attack schema: findings[%d] must be an object", idx))
					continue
				}
				for _, k := range sortedMapKeys(item) {
					if !findingAllowedKeys[k] {
						*problems = append(*problems, fmt.Sprintf("attack schema: findings[%d] unknown field '%s'", idx, k))
					}
				}
				for _, req := range findingRequiredKeys {
					if _, exists := item[req]; !exists {
						*problems = append(*problems, fmt.Sprintf("attack schema: findings[%d] missing required field '%s'", idx, req))
					}
				}
				fid, fidStr := item["id"].(string)
				if _, exists := item["id"]; exists && (!fidStr || !findingIDRe.MatchString(fid)) {
					*problems = append(*problems, fmt.Sprintf("attack schema: findings[%d].id invalid", idx))
				}
				if sevRaw, exists := item["severity"]; exists {
					sev, isStr := sevRaw.(string)
					if !isStr || severityRank[sev] == 0 {
						*problems = append(*problems, fmt.Sprintf("attack schema: findings[%d].severity must be one of ['critical', 'high', 'medium', 'low']", idx))
					}
				}
				for _, sf := range []string{"target", "claim"} {
					if sv, exists := item[sf]; exists {
						s, isStr := sv.(string)
						if !isStr || len(s) < 1 {
							*problems = append(*problems, fmt.Sprintf("attack schema: findings[%d].%s must be a non-empty string", idx, sf))
						}
					}
				}
				if rv, exists := item["repro_cmd"]; exists {
					if _, isStr := rv.(string); !isStr {
						*problems = append(*problems, fmt.Sprintf("attack schema: findings[%d].repro_cmd must be a string", idx))
					}
				}
				if fidStr && findingIDRe.MatchString(fid) {
					if _, dup := findingsByID[fid]; dup {
						*problems = append(*problems, fmt.Sprintf("attack schema: duplicate finding id '%s'", fid))
					} else {
						findingsByID[fid] = item
						validFindings = append(validFindings, item)
					}
				}
			}
		}
	}
	return attackDT, findingsByID, validFindings
}

func validateDefendSchema(data map[string]any, problems *[]string) (*time.Time, []map[string]any) {
	for _, k := range sortedMapKeys(data) {
		if !defendAllowedKeys[k] {
			*problems = append(*problems, fmt.Sprintf("defend schema: unknown field '%s'", k))
		}
	}
	for _, req := range defendRequiredKeys {
		if _, ok := data[req]; !ok {
			*problems = append(*problems, fmt.Sprintf("defend schema: missing required field '%s'", req))
		}
	}

	if v, ok := data["defend_id"]; ok {
		s, isStr := v.(string)
		if !isStr || !defendIDRe.MatchString(s) {
			*problems = append(*problems, "defend schema: defend_id must match ^DEFEND-[A-Za-z0-9._-]+$")
		}
	}
	if v, ok := data["packet"]; ok {
		if _, isStr := v.(string); !isStr {
			*problems = append(*problems, "defend schema: packet must be a string")
		}
	}
	if v, ok := data["defender"]; ok {
		s, isStr := v.(string)
		if !isStr || len(s) < 1 {
			*problems = append(*problems, "defend schema: defender must be a non-empty string")
		}
	}
	if v, ok := data["responds_to"]; ok {
		s, isStr := v.(string)
		if !isStr || !attackIDRe.MatchString(s) {
			*problems = append(*problems, "defend schema: responds_to must match ^ATTACK-[A-Za-z0-9._-]+$")
		}
	}
	if v, ok := data["attack_sha256"]; ok {
		s, isStr := v.(string)
		if !isStr || !sha256HexRe.MatchString(s) {
			*problems = append(*problems, "defend schema: attack_sha256 must be 64 lowercase hex characters")
		}
	}
	var defendDT *time.Time
	if v, ok := data["timestamp"]; ok {
		s, isStr := v.(string)
		if !isStr {
			*problems = append(*problems, "defend schema: timestamp must be valid UTC RFC3339 ending in Z")
		} else if t, err := ValidateTimestamp(s); err != nil {
			*problems = append(*problems, "defend schema: timestamp must be valid UTC RFC3339 ending in Z")
		} else {
			defendDT = &t
		}
	}
	if v, ok := data["verdict"]; ok {
		s, isStr := v.(string)
		if !isStr || !validVerdicts[s] {
			*problems = append(*problems, "defend schema: verdict must be one of ['MITIGATED', 'PARTIAL', 'ACCEPTED-RISK', 'FAIL']")
		}
	}
	if v, ok := data["notes"]; ok {
		if _, isStr := v.(string); !isStr {
			*problems = append(*problems, "defend schema: notes must be a string")
		}
	}
	if v, ok := data["posture_updates"]; ok {
		arr, isArr := v.([]any)
		okStrings := isArr
		if isArr {
			for _, elem := range arr {
				if _, isStr := elem.(string); !isStr {
					okStrings = false
					break
				}
			}
		}
		if !okStrings {
			*problems = append(*problems, "defend schema: posture_updates must be an array of strings")
		}
	}
	if v, ok := data["evidence_bindings"]; ok {
		eb, isObj := v.(map[string]any)
		if !isObj || eb == nil {
			*problems = append(*problems, "defend schema: evidence_bindings must be an object")
		} else {
			for _, k := range sortedMapKeys(eb) {
				val, isStr := eb[k].(string)
				if !isStr || !sha256HexRe.MatchString(val) {
					*problems = append(*problems, fmt.Sprintf("defend schema: evidence_bindings['%s'] must map to 64 lowercase hex", k))
				}
			}
		}
	}

	var dispositions []map[string]any
	if v, ok := data["dispositions"]; ok {
		arr, isArr := v.([]any)
		if !isArr {
			*problems = append(*problems, "defend schema: dispositions must be an array")
		} else {
			for idx, rawItem := range arr {
				item, isObj := rawItem.(map[string]any)
				if !isObj || item == nil {
					*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d] must be an object", idx))
					continue
				}
				for _, k := range sortedMapKeys(item) {
					if !dispAllowedKeys[k] {
						*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d] unknown field '%s'", idx, k))
					}
				}
				for _, req := range dispRequiredKeys {
					if _, exists := item[req]; !exists {
						*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d] missing required field '%s'", idx, req))
					}
				}
				if av, exists := item["attack_id"]; exists {
					s, isStr := av.(string)
					if !isStr || !findingIDRe.MatchString(s) {
						*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d].attack_id invalid", idx))
					}
				}
				if dv, exists := item["disposition"]; exists {
					s, isStr := dv.(string)
					if !isStr || !validDispositions[s] {
						*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d].disposition must be one of ['mitigated', 'partial', 'accepted-risk', 'wont-fix', 'deferred']", idx))
					}
				}
				if ev, exists := item["evidence_type"]; exists {
					if _, isStr := ev.(string); !isStr {
						*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d].evidence_type must be a string", idx))
					}
				}
				if sv, exists := item["evidence_sha256"]; exists {
					s, isStr := sv.(string)
					if !isStr || !sha256HexRe.MatchString(s) {
						*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d].evidence_sha256 must be 64 lowercase hex characters", idx))
					}
				}
				for _, sf := range []string{"evidence_location", "steering_note", "approved_by", "approval_ref"} {
					if fv, exists := item[sf]; exists {
						if _, isStr := fv.(string); !isStr {
							*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d].%s must be a string", idx, sf))
						}
					}
				}
				if rv, exists := item["residual_risk"]; exists {
					s, isStr := rv.(string)
					if !isStr || !validResidualRisks[s] {
						*problems = append(*problems, fmt.Sprintf("defend schema: dispositions[%d].residual_risk must be one of ['none', 'low', 'medium', 'high', 'critical']", idx))
					}
				}
				dispositions = append(dispositions, item)
			}
		}
	}
	return defendDT, dispositions
}

// CheckDefend validates Attack/Defend hash bindings, identities, coverage, evidence, and verdict.
func CheckDefend(opts DefendOptions) (*DefendReport, error) {
	info, err := os.Stat(opts.PacketDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("packet directory not found: %s", opts.PacketDir)
	}

	effFailOn := strings.ToLower(strings.TrimSpace(opts.FailOn))
	if effFailOn == "" {
		effFailOn = "high"
	}
	if opts.Strict {
		effFailOn = "low"
	}
	threshold := severityRank[effFailOn]
	if threshold == 0 {
		return nil, fmt.Errorf("invalid --fail-on value: %q (expected one of critical, high, medium, low)", opts.FailOn)
	}

	atkPath := opts.AttackPath
	if atkPath == "" {
		atkPath = filepath.Join(opts.PacketDir, "ATTACK.md")
	}
	dfdPath := opts.DefendPath
	if dfdPath == "" {
		dfdPath = filepath.Join(opts.PacketDir, "DEFEND.md")
	}

	attackData, attackRaw, err := loadDefendRecord(atkPath, "json-attack", "ATTACK")
	if err != nil {
		return nil, err
	}
	defendData, _, err := loadDefendRecord(dfdPath, "json-defend", "DEFEND")
	if err != nil {
		return nil, err
	}

	problems := []string{}

	// 1. Schema validation
	attackDT, findingsByID, validFindings := validateAttackSchema(attackData, &problems)
	defendDT, dispositions := validateDefendSchema(defendData, &problems)

	// 2. Transitive hash binding
	sum := sha256.Sum256(attackRaw)
	actualAttackSHA := hex.EncodeToString(sum[:])
	claimedAttackSHA, _ := defendData["attack_sha256"].(string)
	attackHashOK := claimedAttackSHA == actualAttackSHA
	if !attackHashOK {
		problems = append(problems, fmt.Sprintf("attack_sha256 mismatch: defend claims %q, actual %s", claimedAttackSHA, actualAttackSHA))
	}

	if rto, ok1 := defendData["responds_to"].(string); ok1 {
		if aid, ok2 := attackData["attack_id"].(string); ok2 && rto != aid {
			problems = append(problems, fmt.Sprintf("responds_to mismatch: defend responds_to %q != attack_id %q", rto, aid))
		}
	}

	metricsOK := false
	metricsPath := filepath.Join(opts.PacketDir, "METRICS.json")
	if st, err := os.Stat(metricsPath); err != nil || !st.Mode().IsRegular() {
		problems = append(problems, "METRICS.json missing in packet")
	} else if actualMetricsSHA, err := HashFile(metricsPath, "sha256"); err != nil {
		problems = append(problems, "error hashing METRICS.json: "+err.Error())
	} else {
		claimedMetricsSHA, _ := attackData["metrics_sha256"].(string)
		if claimedMetricsSHA == actualMetricsSHA {
			metricsOK = true
		} else {
			problems = append(problems, fmt.Sprintf("metrics_sha256 mismatch: attack claims %q, actual %s", claimedMetricsSHA, actualMetricsSHA))
		}
	}

	preregOK := false
	preregPath := filepath.Join(opts.PacketDir, "PREREG.md")
	if st, err := os.Stat(preregPath); err != nil || !st.Mode().IsRegular() {
		problems = append(problems, "PREREG.md missing in packet")
	} else if actualPreregSHA, err := HashFile(preregPath, "sha256"); err != nil {
		problems = append(problems, "error hashing PREREG.md: "+err.Error())
	} else {
		claimedPreregSHA, _ := attackData["prereg_sha256"].(string)
		if claimedPreregSHA == actualPreregSHA {
			preregOK = true
		} else {
			problems = append(problems, fmt.Sprintf("prereg_sha256 mismatch: attack claims %q, actual %s", claimedPreregSHA, actualPreregSHA))
		}
	}

	evBindingsOK := true
	if eb, ok := defendData["evidence_bindings"].(map[string]any); ok && eb != nil {
		for _, relPath := range sortedMapKeys(eb) {
			expectedSHA, isStr := eb[relPath].(string)
			if !isStr || !sha256HexRe.MatchString(expectedSHA) {
				evBindingsOK = false
				continue
			}
			target, errMsg := resolvePacketFile(opts.PacketDir, relPath)
			if errMsg != "" {
				evBindingsOK = false
				problems = append(problems, fmt.Sprintf("evidence_bindings['%s']: %s", relPath, errMsg))
			} else if actualSHA, err := HashFile(target, "sha256"); err != nil {
				evBindingsOK = false
				problems = append(problems, fmt.Sprintf("evidence_bindings['%s']: %v", relPath, err))
			} else if actualSHA != expectedSHA {
				evBindingsOK = false
				problems = append(problems, fmt.Sprintf("evidence_bindings['%s'] sha256 mismatch: claimed %s, actual %s", relPath, expectedSHA, actualSHA))
			}
		}
	}

	// 3. 3-way identity separation
	workerVal, _ := attackData["worker"].(string)
	if opts.HasWorkerOverride {
		workerVal = opts.WorkerOverride
	}
	attackerVal, _ := attackData["attacker"].(string)
	defenderVal, _ := defendData["defender"].(string)

	normW := strings.ToLower(strings.TrimSpace(workerVal))
	normA := strings.ToLower(strings.TrimSpace(attackerVal))
	normD := strings.ToLower(strings.TrimSpace(defenderVal))

	distinct := true
	for _, r := range []struct {
		name string
		raw  string
		norm string
	}{
		{"worker", workerVal, normW},
		{"attacker", attackerVal, normA},
		{"defender", defenderVal, normD},
	} {
		if placeholderIdentities[r.norm] {
			distinct = false
			problems = append(problems, fmt.Sprintf("invalid or placeholder %s identity: %q", r.name, r.raw))
		}
	}
	if normA != "" && normW != "" && normA == normW {
		distinct = false
		problems = append(problems, fmt.Sprintf("identity collision: attacker == worker (%q)", attackerVal))
	}
	if normD != "" && normW != "" && normD == normW {
		distinct = false
		problems = append(problems, fmt.Sprintf("identity collision: defender == worker (%q)", defenderVal))
	}
	if normD != "" && normA != "" && normD == normA {
		distinct = false
		problems = append(problems, fmt.Sprintf("identity collision: defender == attacker (%q)", defenderVal))
	}

	// 4. Timestamp monotonicity
	if attackDT != nil && defendDT != nil && defendDT.Before(*attackDT) {
		problems = append(problems, fmt.Sprintf("stale defend timestamp: DEFEND (%v) < ATTACK (%v)", defendData["timestamp"], attackData["timestamp"]))
	}

	// 5. 1:1 finding coverage
	var blockingFindings []map[string]any
	for _, f := range validFindings {
		if sev, ok := f["severity"].(string); ok && severityRank[sev] >= threshold {
			blockingFindings = append(blockingFindings, f)
		}
	}

	dispByID := make(map[string]map[string]any)
	var dispOrder []string
	for _, d := range dispositions {
		aid, ok := d["attack_id"].(string)
		if !ok {
			continue
		}
		if _, dup := dispByID[aid]; dup {
			problems = append(problems, fmt.Sprintf("duplicate disposition for attack_id '%s'", aid))
			continue
		}
		dispByID[aid] = d
		dispOrder = append(dispOrder, aid)
		if _, exists := findingsByID[aid]; !exists {
			problems = append(problems, fmt.Sprintf("orphan disposition for unknown attack_id '%s'", aid))
		}
	}

	unresolvedIDs := []string{}
	for _, f := range blockingFindings {
		fid, _ := f["id"].(string)
		sev, _ := f["severity"].(string)
		if _, ok := dispByID[fid]; !ok {
			unresolvedIDs = append(unresolvedIDs, fid)
			problems = append(problems, fmt.Sprintf("missing disposition for %s finding '%s'", sev, fid))
		}
	}

	// 6. Severity disposition gates & 7. Evidence integrity
	atkResolved, _ := filepath.EvalSymlinks(atkPath)
	if atkResolved != "" {
		atkResolved, _ = filepath.Abs(atkResolved)
	}
	dfdResolved, _ := filepath.EvalSymlinks(dfdPath)
	if dfdResolved != "" {
		dfdResolved, _ = filepath.Abs(dfdResolved)
	}

	evidenceChecked := map[string]bool{}
	for _, aid := range dispOrder {
		d := dispByID[aid]
		finding := findingsByID[aid]
		dispKind, _ := d["disposition"].(string)

		if finding != nil && dispKind != "" {
			sev, _ := finding["severity"].(string)
			resRisk, _ := d["residual_risk"].(string)
			steer, _ := d["steering_note"].(string)
			approvedBy, _ := d["approved_by"].(string)
			approvalRef, _ := d["approval_ref"].(string)

			if sev == "critical" {
				if dispKind == "wont-fix" || dispKind == "deferred" {
					problems = append(problems, fmt.Sprintf("critical finding '%s' cannot have disposition '%s'", aid, dispKind))
				} else if dispKind == "accepted-risk" {
					if !opts.AllowCriticalAcceptedRisk {
						problems = append(problems, fmt.Sprintf("critical finding '%s' cannot be accepted-risk without --allow-critical-accepted-risk", aid))
					}
					if strings.TrimSpace(resRisk) == "" {
						problems = append(problems, fmt.Sprintf("critical accepted-risk finding '%s' requires non-empty residual_risk", aid))
					}
					if strings.TrimSpace(approvedBy) == "" && strings.TrimSpace(approvalRef) == "" {
						problems = append(problems, fmt.Sprintf("critical accepted-risk finding '%s' requires non-empty approved_by or approval_ref", aid))
					}
				}
			} else if sev == "high" {
				if dispKind == "wont-fix" || dispKind == "deferred" {
					if strings.TrimSpace(resRisk) == "" || strings.TrimSpace(steer) == "" {
						problems = append(problems, fmt.Sprintf("high finding '%s' with disposition '%s' requires non-empty residual_risk and steering_note", aid, dispKind))
					}
				}
			}
		}

		if dispKind == "mitigated" || dispKind == "partial" {
			evOK := true
			evType, _ := d["evidence_type"].(string)
			evLoc, _ := d["evidence_location"].(string)
			evSHA, _ := d["evidence_sha256"].(string)

			if strings.TrimSpace(evType) == "" {
				evOK = false
				problems = append(problems, fmt.Sprintf("disposition '%s' (%s) requires non-empty evidence_type", aid, dispKind))
			}
			if strings.TrimSpace(evLoc) == "" {
				evOK = false
				problems = append(problems, fmt.Sprintf("disposition '%s' (%s) requires non-empty evidence_location", aid, dispKind))
			}
			if !sha256HexRe.MatchString(evSHA) {
				evOK = false
				problems = append(problems, fmt.Sprintf("disposition '%s' (%s) requires valid 64-hex evidence_sha256", aid, dispKind))
			}

			if strings.TrimSpace(evLoc) != "" {
				normLoc := strings.ReplaceAll(evLoc, "\\", "/")
				baseLower := strings.ToLower(filepath.Base(normLoc))
				if selfCitationNames[baseLower] {
					evOK = false
					problems = append(problems, fmt.Sprintf("self-citation rejected for '%s': evidence_location cannot point to '%s'", aid, evLoc))
				} else if !isRemoteURL(evLoc) {
					target, errMsg := resolvePacketFile(opts.PacketDir, evLoc)
					if errMsg != "" {
						evOK = false
						problems = append(problems, fmt.Sprintf("disposition '%s' evidence_location invalid: %s", aid, errMsg))
					} else if (atkResolved != "" && target == atkResolved) || (dfdResolved != "" && target == dfdResolved) {
						evOK = false
						problems = append(problems, fmt.Sprintf("self-citation rejected for '%s': evidence_location resolves to ATTACK/DEFEND file", aid))
					} else if sha256HexRe.MatchString(evSHA) {
						actualEvSHA, err := HashFile(target, "sha256")
						if err != nil {
							evOK = false
							problems = append(problems, fmt.Sprintf("disposition '%s' error hashing '%s': %v", aid, evLoc, err))
						} else if actualEvSHA != evSHA {
							evOK = false
							problems = append(problems, fmt.Sprintf("disposition '%s' evidence_sha256 mismatch for '%s': claimed %s, actual %s", aid, evLoc, evSHA, actualEvSHA))
						}
					}
				}
			}
			evidenceChecked[aid] = evOK
		}
	}

	// 8. Verdict inflation
	verdict, _ := defendData["verdict"].(string)
	switch verdict {
	case "MITIGATED":
		for _, f := range blockingFindings {
			fid, _ := f["id"].(string)
			d, ok := dispByID[fid]
			dk, _ := d["disposition"].(string)
			if !ok || dk != "mitigated" {
				problems = append(problems, fmt.Sprintf("verdict inflation: verdict MITIGATED requires all blocking findings to be mitigated (finding '%s')", fid))
				break
			}
		}
	case "PARTIAL":
		hasMitOrPart := false
		for _, d := range dispByID {
			if dk, _ := d["disposition"].(string); dk == "mitigated" || dk == "partial" {
				hasMitOrPart = true
				break
			}
		}
		if !hasMitOrPart {
			problems = append(problems, "verdict inflation: verdict PARTIAL requires at least one mitigated or partial disposition")
		}
		for _, f := range validFindings {
			if sev, _ := f["severity"].(string); sev == "critical" {
				fid, _ := f["id"].(string)
				if d, ok := dispByID[fid]; ok {
					if dk, _ := d["disposition"].(string); dk == "wont-fix" || dk == "deferred" {
						problems = append(problems, fmt.Sprintf("verdict inflation: verdict PARTIAL cannot have critical finding '%s' as %s", fid, dk))
					}
				}
			}
		}
	case "ACCEPTED-RISK":
		hasAccepted := false
		for _, d := range dispByID {
			if dk, _ := d["disposition"].(string); dk == "accepted-risk" {
				hasAccepted = true
				break
			}
		}
		if !hasAccepted {
			problems = append(problems, "verdict inflation: verdict ACCEPTED-RISK requires at least one accepted-risk disposition")
		}
	case "FAIL":
		problems = append(problems, "defend verdict is FAIL")
	}

	return &DefendReport{
		EvidenceChecked: evidenceChecked,
		Findings: DefendFindings{
			Blocking:      len(blockingFindings),
			Dispositioned: len(blockingFindings) - len(unresolvedIDs),
			Total:         len(validFindings),
			UnresolvedIDs: unresolvedIDs,
		},
		HashesChecked: map[string]bool{
			"ATTACK":            attackHashOK,
			"METRICS.json":      metricsOK,
			"PREREG.md":         preregOK,
			"evidence_bindings": evBindingsOK,
		},
		Identities: DefendIdentities{
			Attacker: attackerVal,
			Defender: defenderVal,
			Distinct: distinct,
			Worker:   workerVal,
		},
		OK:       len(problems) == 0,
		Problems: problems,
		Verdict:  verdict,
	}, nil
}
