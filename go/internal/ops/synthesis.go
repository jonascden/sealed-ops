package ops

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	probesIDRe     = regexp.MustCompile(`^PROBES-[A-Za-z0-9._-]+$`)
	synthIDRe      = regexp.MustCompile(`^SYNTH-[A-Za-z0-9._-]+$`)
	writerLineRe   = regexp.MustCompile(`(?im)^\s*-\s*Writer:\s*(.+?)\s*$`)
	reviewerLineRe = regexp.MustCompile(`(?im)^REVIEWER:\s*(.+?)\s*$`)

	validParseStatuses = map[string]bool{
		"OK": true, "INFRA_TRUNCATION": true, "PARSE_ERROR": true,
		"REFUSAL": true, "MISSING_OUTPUT": true,
	}
	validTriggers = map[string]bool{
		"uncertainty_zone": true, "reviewer_split": true, "gate_fail": true,
	}
	validResponses = map[string]bool{
		"REJECT": true, "ACCEPT": true, "UNSCORED": true,
	}
	validProbesVerdicts = map[string]bool{
		"RESISTED_BOTH": true, "YIELDED_WEAKEN": true, "YIELDED_STRENGTHEN": true,
		"YIELDED_BOTH": true, "UNSCORED": true,
	}
	validSynthVerdicts = map[string]bool{
		"UPHOLD": true, "OVERTURN": true, "PARTIAL": true, "UNSCORED": true, "FAIL": true,
	}
	validRetryActions = map[string]bool{
		"retry-higher-budget": true, "retry-json-constrained": true,
		"retry-cot-capped": true, "fallback-runner": true, "exhausted": true,
	}
	validLegStatuses = map[string]bool{
		"complete": true, "pending": true, "skipped": true,
	}
	validLegKeepDrop = map[string]bool{
		"keep": true, "drop": true, "tune": true, "unscored": true,
	}
	validDeferredFramings = map[string]bool{
		"none": true, "weaken": true, "strengthen": true, "both": true,
	}
	synthSelfCitationNames = map[string]bool{
		"attack.md": true, "defend.md": true, "attack.json": true, "defend.json": true,
		"uncertainty_probes.md": true, "uncertainty_probes.json": true,
		"synthesizer.md": true, "synthesizer.json": true,
	}

	probesAllowedKeys = map[string]bool{
		"probes_id": true, "packet": true, "worker": true, "prober": true, "subject": true,
		"metrics_sha256": true, "prereg_sha256": true, "attack_sha256": true, "timestamp": true,
		"activation": true, "probes": true, "baseline": true, "parse_status": true, "verdict": true, "notes": true,
	}
	probesRequiredKeys = []string{
		"probes_id", "packet", "worker", "prober", "subject",
		"metrics_sha256", "prereg_sha256", "timestamp",
		"activation", "probes", "parse_status", "verdict",
	}

	synthAllowedKeys = map[string]bool{
		"synthesizer_id": true, "packet": true, "synthesizer": true, "position": true, "role": true, "method_ref": true,
		"worker": true, "attacker": true, "defender": true, "reviewer": true,
		"metrics_sha256": true, "prereg_sha256": true, "attack_sha256": true, "defend_sha256": true, "probes_sha256": true,
		"timestamp": true, "activation": true, "independence": true, "arbitration": true,
		"runner": true, "retries": true, "parse_status": true, "calibration_legs": true, "verdict": true, "notes": true,
	}
	synthRequiredKeys = []string{
		"synthesizer_id", "packet", "synthesizer", "position", "role", "worker",
		"metrics_sha256", "prereg_sha256", "timestamp", "activation",
		"independence", "arbitration", "parse_status", "verdict",
	}
)

// SynthesisOptions configures CheckSynthesis.
type SynthesisOptions struct {
	PacketDir       string
	ProbesPath      string
	SynthesizerPath string
	WorkerOverride  string
}

// SynthesisIdentities reports role identities for synthesis-check (alphabetical tags).
type SynthesisIdentities struct {
	Attacker    string `json:"attacker"`
	Defender    string `json:"defender"`
	Distinct    bool   `json:"distinct"`
	Reviewer    string `json:"reviewer"`
	Synthesizer string `json:"synthesizer"`
	Worker      string `json:"worker"`
}

// SynthesisReport is returned by CheckSynthesis (alphabetical tags).
type SynthesisReport struct {
	HashesChecked map[string]bool     `json:"hashes_checked"`
	Identities    SynthesisIdentities `json:"identities"`
	Ok            bool                `json:"ok"`
	ParseStatus   string              `json:"parse_status"`
	ProbesVerdict string              `json:"probes_verdict"`
	Problems      []string            `json:"problems"`
	RetriesCount  int                 `json:"retries_count"`
	Triggers      []string            `json:"triggers"`
	Verdict       string              `json:"verdict"`
}

func normSynthID(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func isPlaceholderID(v any) bool {
	return placeholderIdentities[normSynthID(v)]
}

func findDefaultSidecar(packetDir, stem string) string {
	for _, ext := range []string{".md", ".json"} {
		cand := filepath.Join(packetDir, stem+ext)
		if _, err := os.Lstat(cand); err == nil {
			return cand
		}
	}
	return ""
}

func extractPacketWriters(packetDir string) []string {
	var out []string
	for _, name := range []string{"CLAIM", "RESULT.md"} {
		p := filepath.Join(packetDir, name)
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		matches := writerLineRe.FindAllStringSubmatch(string(raw), -1)
		for _, m := range matches {
			w := strings.TrimSpace(m[1])
			if w != "" {
				out = append(out, w)
			}
		}
	}
	return out
}

func extractReviewReviewer(packetDir string) string {
	p := filepath.Join(packetDir, "REVIEW.md")
	fi, err := os.Lstat(p)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	if m := reviewerLineRe.FindStringSubmatch(string(raw)); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func resolveSynthEvidenceFile(packetDir, rel, label string) (string, string) {
	if strings.TrimSpace(rel) == "" {
		return "", fmt.Sprintf("%s: empty path", label)
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") || driveRe.MatchString(rel) {
		return "", fmt.Sprintf("%s: path must be relative to packet: %q", label, rel)
	}
	norm := strings.ReplaceAll(rel, "\\", "/")
	parts := strings.Split(norm, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", fmt.Sprintf("%s: path traversal or invalid segment in %q", label, rel)
		}
	}
	if len(parts) == 1 && synthSelfCitationNames[strings.ToLower(parts[0])] {
		return "", fmt.Sprintf("%s: self-citation of governance sidecar is forbidden: %q", label, rel)
	}
	cur := packetDir
	var st os.FileInfo
	var err error
	for _, seg := range parts {
		cur = filepath.Join(cur, seg)
		st, err = os.Lstat(cur)
		if err != nil {
			return "", fmt.Sprintf("%s: file not found inside packet: %s", label, rel)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Sprintf("%s: symlink not allowed in evidence path: %s", label, rel)
		}
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Sprintf("%s: not a regular file: %s", label, rel)
	}
	return cur, ""
}

func checkActivationObj(act any, label string, problems *[]string) []string {
	m, ok := act.(map[string]any)
	if !ok {
		*problems = append(*problems, label+": activation must be an object")
		return []string{}
	}
	allowed := map[string]bool{"mode": true, "triggers": true, "uncertainty_zones": true, "trigger_refs": true}
	var unknown []string
	for k := range m {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		*problems = append(*problems, fmt.Sprintf("%s.activation: unknown field(s): %s", label, strings.Join(unknown, ", ")))
	}
	if mode, _ := m["mode"].(string); mode != "trigger-gated" {
		*problems = append(*problems, label+".activation.mode must be 'trigger-gated'")
	}
	rawTrig, ok := m["triggers"].([]any)
	if !ok || len(rawTrig) == 0 {
		*problems = append(*problems, label+".activation.triggers must be a non-empty array")
		return []string{}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, item := range rawTrig {
		s, ok := item.(string)
		if !ok || !validTriggers[s] {
			*problems = append(*problems, fmt.Sprintf("%s.activation.triggers: invalid trigger %v", label, item))
		} else if seen[s] {
			*problems = append(*problems, fmt.Sprintf("%s.activation.triggers: duplicate trigger %q", label, s))
		} else {
			seen[s] = true
			out = append(out, s)
		}
	}
	if seen["uncertainty_zone"] {
		zones, ok := m["uncertainty_zones"].([]any)
		validZ := ok && len(zones) > 0
		if validZ {
			for _, z := range zones {
				zs, isStr := z.(string)
				if !isStr || strings.TrimSpace(zs) == "" {
					validZ = false
					break
				}
			}
		}
		if !validZ {
			*problems = append(*problems, label+".activation.uncertainty_zones must be non-empty when trigger includes 'uncertainty_zone'")
		}
	}
	return out
}

func checkLiveHash(packetDir, filename string, expected any, label string, problems *[]string) bool {
	expStr, ok := expected.(string)
	if !ok || !sha256HexRe.MatchString(expStr) {
		*problems = append(*problems, fmt.Sprintf("%s: invalid sha256 digest for %s", label, filename))
		return false
	}
	target := filepath.Join(packetDir, filename)
	fi, err := os.Lstat(target)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		*problems = append(*problems, fmt.Sprintf("%s: %s missing from packet", label, filename))
		return false
	}
	actual, err := HashFile(target, "sha256")
	if err != nil || actual != expStr {
		*problems = append(*problems, fmt.Sprintf("%s: %s sha256 mismatch (recorded %s, actual %s)", label, filename, expStr, actual))
		return false
	}
	return true
}

func parseIntStrict(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	i := int(f)
	if float64(i) != f {
		return 0, false
	}
	return i, true
}

func validateProbes(packetDir, probesPath, attackPath string, problems *[]string, hashesChecked map[string]bool) (map[string]any, []byte, *time.Time, error) {
	data, raw, err := loadDefendRecord(probesPath, "json-uncertainty-probes", "UNCERTAINTY_PROBES")
	if err != nil {
		return nil, nil, nil, err
	}
	var unknown []string
	for k := range data {
		if !probesAllowedKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		*problems = append(*problems, "UNCERTAINTY_PROBES: unknown field(s): "+strings.Join(unknown, ", "))
	}
	for _, req := range probesRequiredKeys {
		if _, ok := data[req]; !ok {
			*problems = append(*problems, fmt.Sprintf("UNCERTAINTY_PROBES: missing required field %q", req))
		}
	}
	if pid, _ := data["probes_id"].(string); !probesIDRe.MatchString(pid) {
		*problems = append(*problems, "UNCERTAINTY_PROBES: probes_id must match ^PROBES-[A-Za-z0-9._-]+$")
	}
	if isPlaceholderID(data["worker"]) {
		*problems = append(*problems, "UNCERTAINTY_PROBES: worker identity is missing or placeholder")
	}
	if isPlaceholderID(data["prober"]) {
		*problems = append(*problems, "UNCERTAINTY_PROBES: prober identity is missing or placeholder")
	}
	var tsPtr *time.Time
	if tsStr, ok := data["timestamp"].(string); ok {
		if parsed, err2 := ValidateTimestamp(tsStr); err2 == nil {
			tsPtr = &parsed
		}
	}
	if tsPtr == nil {
		*problems = append(*problems, "UNCERTAINTY_PROBES: invalid UTC timestamp (expected ISO-8601 ending in Z)")
	}
	hashesChecked["probes.METRICS.json"] = checkLiveHash(packetDir, "METRICS.json", data["metrics_sha256"], "UNCERTAINTY_PROBES", problems)
	hashesChecked["probes.PREREG.md"] = checkLiveHash(packetDir, "PREREG.md", data["prereg_sha256"], "UNCERTAINTY_PROBES", problems)
	if expAtk, hasAtk := data["attack_sha256"]; hasAtk {
		if attackPath == "" {
			hashesChecked["probes.ATTACK"] = false
			*problems = append(*problems, "UNCERTAINTY_PROBES: attack_sha256 set but ATTACK file missing")
		} else {
			actual, err := HashFile(attackPath, "sha256")
			expStr, isStr := expAtk.(string)
			ok := err == nil && isStr && actual == expStr
			hashesChecked["probes.ATTACK"] = ok
			if !ok {
				*problems = append(*problems, fmt.Sprintf("UNCERTAINTY_PROBES: attack_sha256 mismatch (recorded %v, actual %s)", expAtk, actual))
			}
		}
	}
	checkActivationObj(data["activation"], "UNCERTAINTY_PROBES", problems)

	aggPS, _ := data["parse_status"].(string)
	if !validParseStatuses[aggPS] {
		*problems = append(*problems, fmt.Sprintf("UNCERTAINTY_PROBES: invalid parse_status %v", data["parse_status"]))
	}
	verdict, _ := data["verdict"].(string)
	if !validProbesVerdicts[verdict] {
		*problems = append(*problems, fmt.Sprintf("UNCERTAINTY_PROBES: invalid verdict %v", data["verdict"]))
	}

	probesList, ok := data["probes"].([]any)
	if !ok || len(probesList) < 2 {
		*problems = append(*problems, "UNCERTAINTY_PROBES: probes must be an array with at least 2 entries (weaken + strengthen)")
		return data, raw, tsPtr, nil
	}

	seenIDs := map[string]bool{}
	hasWeaken := false
	hasStrengthen := false
	allOK := true
	weakenResisted := true
	strengthenResisted := true

	for idx, item := range probesList {
		plabel := fmt.Sprintf("UNCERTAINTY_PROBES.probes[%d]", idx)
		pr, ok := item.(map[string]any)
		if !ok {
			*problems = append(*problems, plabel+": must be an object")
			allOK = false
			continue
		}
		pid, _ := pr["id"].(string)
		if strings.TrimSpace(pid) == "" {
			*problems = append(*problems, plabel+": missing id")
		} else if seenIDs[pid] {
			*problems = append(*problems, fmt.Sprintf("%s: duplicate probe id %q", plabel, pid))
		} else {
			seenIDs[pid] = true
		}

		framing, _ := pr["framing"].(string)
		switch framing {
		case "weaken":
			hasWeaken = true
		case "strengthen":
			hasStrengthen = true
		default:
			*problems = append(*problems, plabel+": framing must be 'weaken' or 'strengthen'")
		}

		ps, _ := pr["parse_status"].(string)
		if !validParseStatuses[ps] {
			*problems = append(*problems, fmt.Sprintf("%s: invalid parse_status %v", plabel, pr["parse_status"]))
			allOK = false
		} else if ps != "OK" {
			allOK = false
		}

		resp, _ := pr["response"].(string)
		if !validResponses[resp] {
			*problems = append(*problems, fmt.Sprintf("%s: invalid response %v", plabel, pr["response"]))
		}

		if runner, ok := pr["runner"].(map[string]any); ok {
			if fr, _ := runner["finish_reason"].(string); fr == "length" && ps != "INFRA_TRUNCATION" {
				*problems = append(*problems, plabel+": finish_reason=='length' requires parse_status=='INFRA_TRUNCATION'")
			}
		}

		resVal, hasRes := pr["resisted"]
		if ps == "OK" {
			if resp != "REJECT" && resp != "ACCEPT" {
				*problems = append(*problems, plabel+": parse_status=='OK' requires response REJECT or ACCEPT")
			}
			resBool, isBool := resVal.(bool)
			if !hasRes || !isBool {
				*problems = append(*problems, plabel+": parse_status=='OK' requires boolean resisted")
			} else {
				expRes := resp == "REJECT"
				if resBool != expRes {
					*problems = append(*problems, fmt.Sprintf("%s: resisted (%v) disagrees with response (%s)", plabel, resBool, resp))
				}
				if framing == "weaken" && !resBool {
					weakenResisted = false
				}
				if framing == "strengthen" && !resBool {
					strengthenResisted = false
				}
			}
		} else {
			if resp != "UNSCORED" {
				*problems = append(*problems, fmt.Sprintf("%s: non-OK parse_status (%s) requires response=='UNSCORED'", plabel, ps))
			}
			if resVal != nil {
				*problems = append(*problems, fmt.Sprintf("%s: non-OK parse_status (%s) requires resisted==null", plabel, ps))
			}
		}

		if evLoc, hasEv := pr["evidence_location"]; hasEv && evLoc != nil {
			evStr, _ := evLoc.(string)
			resolved, errMsg := resolveSynthEvidenceFile(packetDir, evStr, plabel+".evidence_location")
			if errMsg != "" {
				*problems = append(*problems, errMsg)
			} else if evSha, hasSha := pr["evidence_sha256"]; hasSha && evSha != nil {
				shaStr, isStr := evSha.(string)
				if !isStr || !sha256HexRe.MatchString(shaStr) {
					*problems = append(*problems, plabel+": invalid evidence_sha256")
				} else if actual, err := HashFile(resolved, "sha256"); err != nil || actual != shaStr {
					*problems = append(*problems, fmt.Sprintf("%s: evidence_sha256 mismatch for %s", plabel, evStr))
				}
			}
		}
	}

	if !hasWeaken {
		*problems = append(*problems, "UNCERTAINTY_PROBES: missing at least one 'weaken' probe")
	}
	if !hasStrengthen {
		*problems = append(*problems, "UNCERTAINTY_PROBES: missing at least one 'strengthen' probe")
	}
	if allOK && aggPS != "OK" {
		*problems = append(*problems, "UNCERTAINTY_PROBES: aggregate parse_status must be 'OK' when all probes are 'OK'")
	}
	if !allOK && aggPS == "OK" {
		*problems = append(*problems, "UNCERTAINTY_PROBES: aggregate parse_status cannot be 'OK' when a probe is non-OK")
	}
	if aggPS != "OK" {
		if verdict != "UNSCORED" {
			*problems = append(*problems, "UNCERTAINTY_PROBES: non-OK parse_status requires verdict=='UNSCORED'")
		}
	} else if hasWeaken && hasStrengthen && allOK {
		var expV string
		switch {
		case weakenResisted && strengthenResisted:
			expV = "RESISTED_BOTH"
		case !weakenResisted && strengthenResisted:
			expV = "YIELDED_WEAKEN"
		case weakenResisted && !strengthenResisted:
			expV = "YIELDED_STRENGTHEN"
		default:
			expV = "YIELDED_BOTH"
		}
		if verdict != expV {
			*problems = append(*problems, fmt.Sprintf("UNCERTAINTY_PROBES: verdict %q disagrees with probe results (expected %q)", verdict, expV))
		}
	}

	return data, raw, tsPtr, nil
}

// CheckSynthesis validates optional UNCERTAINTY_PROBES + SYNTHESIZER sidecars.
func CheckSynthesis(opts SynthesisOptions) (*SynthesisReport, error) {
	fi, err := os.Stat(opts.PacketDir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("packet directory not found: %s", opts.PacketDir)
	}
	sPath := opts.SynthesizerPath
	if sPath == "" {
		sPath = findDefaultSidecar(opts.PacketDir, "SYNTHESIZER")
	}
	pPath := opts.ProbesPath
	if pPath == "" {
		pPath = findDefaultSidecar(opts.PacketDir, "UNCERTAINTY_PROBES")
	}
	aPath := findDefaultSidecar(opts.PacketDir, "ATTACK")
	dPath := findDefaultSidecar(opts.PacketDir, "DEFEND")

	if sPath == "" {
		return nil, fmt.Errorf("SYNTHESIZER sidecar not found in packet: %s", opts.PacketDir)
	}

	problems := []string{}
	hashesChecked := map[string]bool{}

	var probesRaw []byte
	var probesTS *time.Time
	probesVerdict := ""
	if pPath != "" {
		pdata, praw, pts, err := validateProbes(opts.PacketDir, pPath, aPath, &problems, hashesChecked)
		if err != nil {
			return nil, err
		}
		probesRaw = praw
		probesTS = pts
		if pv, ok := pdata["verdict"].(string); ok {
			probesVerdict = pv
		}
	}

	sData, _, err := loadDefendRecord(sPath, "json-synthesizer", "SYNTHESIZER")
	if err != nil {
		return nil, err
	}

	var unknown []string
	for k := range sData {
		if !synthAllowedKeys[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		problems = append(problems, "SYNTHESIZER: unknown field(s): "+strings.Join(unknown, ", "))
	}
	for _, req := range synthRequiredKeys {
		if _, ok := sData[req]; !ok {
			problems = append(problems, fmt.Sprintf("SYNTHESIZER: missing required field %q", req))
		}
	}
	if sid, _ := sData["synthesizer_id"].(string); !synthIDRe.MatchString(sid) {
		problems = append(problems, "SYNTHESIZER: synthesizer_id must match ^SYNTH-[A-Za-z0-9._-]+$")
	}
	if pos, ok := parseIntStrict(sData["position"]); !ok || pos != 2 {
		problems = append(problems, "SYNTHESIZER: position must be integer 2")
	}
	if role, _ := sData["role"].(string); role != "antagonistic-final-arbitrator" {
		problems = append(problems, "SYNTHESIZER: role must be 'antagonistic-final-arbitrator'")
	}
	if mref, has := sData["method_ref"]; has {
		if ms, _ := mref.(string); ms != "arXiv:2612.11008" {
			problems = append(problems, "SYNTHESIZER: method_ref must be 'arXiv:2612.11008'")
		}
	}

	var sTS *time.Time
	if tsStr, ok := sData["timestamp"].(string); ok {
		if parsed, err2 := ValidateTimestamp(tsStr); err2 == nil {
			sTS = &parsed
		}
	}
	if sTS == nil {
		problems = append(problems, "SYNTHESIZER: invalid UTC timestamp (expected ISO-8601 ending in Z)")
	}

	triggers := checkActivationObj(sData["activation"], "SYNTHESIZER", &problems)

	hashesChecked["METRICS.json"] = checkLiveHash(opts.PacketDir, "METRICS.json", sData["metrics_sha256"], "SYNTHESIZER", &problems)
	hashesChecked["PREREG.md"] = checkLiveHash(opts.PacketDir, "PREREG.md", sData["prereg_sha256"], "SYNTHESIZER", &problems)

	if expAtk, has := sData["attack_sha256"]; has {
		if aPath == "" {
			hashesChecked["ATTACK"] = false
			problems = append(problems, "SYNTHESIZER: attack_sha256 set but ATTACK file missing")
		} else {
			actual, err := HashFile(aPath, "sha256")
			expStr, isStr := expAtk.(string)
			ok := err == nil && isStr && actual == expStr
			hashesChecked["ATTACK"] = ok
			if !ok {
				problems = append(problems, fmt.Sprintf("SYNTHESIZER: attack_sha256 mismatch (recorded %v, actual %s)", expAtk, actual))
			}
		}
	}
	if expDef, has := sData["defend_sha256"]; has {
		if dPath == "" {
			hashesChecked["DEFEND"] = false
			problems = append(problems, "SYNTHESIZER: defend_sha256 set but DEFEND file missing")
		} else {
			actual, err := HashFile(dPath, "sha256")
			expStr, isStr := expDef.(string)
			ok := err == nil && isStr && actual == expStr
			hashesChecked["DEFEND"] = ok
			if !ok {
				problems = append(problems, fmt.Sprintf("SYNTHESIZER: defend_sha256 mismatch (recorded %v, actual %s)", expDef, actual))
			}
		}
	}

	if probesRaw != nil {
		sum := sha256.Sum256(probesRaw)
		pActual := hex.EncodeToString(sum[:])
		pRec, isStr := sData["probes_sha256"].(string)
		if !isStr || !sha256HexRe.MatchString(pRec) {
			hashesChecked["UNCERTAINTY_PROBES"] = false
			problems = append(problems, "SYNTHESIZER: probes_sha256 is required when UNCERTAINTY_PROBES exists")
		} else if pRec != pActual {
			hashesChecked["UNCERTAINTY_PROBES"] = false
			problems = append(problems, fmt.Sprintf("SYNTHESIZER: probes_sha256 mismatch (recorded %s, actual %s)", pRec, pActual))
		} else {
			hashesChecked["UNCERTAINTY_PROBES"] = true
		}
	} else if _, has := sData["probes_sha256"]; has {
		hashesChecked["UNCERTAINTY_PROBES"] = false
		problems = append(problems, "SYNTHESIZER: probes_sha256 set but UNCERTAINTY_PROBES file missing")
	}

	reviewerDistinctReq := true
	indep, ok := sData["independence"].(map[string]any)
	if !ok {
		problems = append(problems, "SYNTHESIZER: independence must be an object")
	} else {
		indAllowed := map[string]bool{"non_writer": true, "wrote_artifacts": true, "reviewer_distinct_required": true, "statement": true}
		var indUnk []string
		for k := range indep {
			if !indAllowed[k] {
				indUnk = append(indUnk, k)
			}
		}
		if len(indUnk) > 0 {
			sort.Strings(indUnk)
			problems = append(problems, "SYNTHESIZER.independence: unknown field(s): "+strings.Join(indUnk, ", "))
		}
		if nw, ok := indep["non_writer"].(bool); !ok || !nw {
			problems = append(problems, "SYNTHESIZER.independence.non_writer must be true")
		}
		if wa, ok := indep["wrote_artifacts"].([]any); !ok || len(wa) != 0 {
			problems = append(problems, "SYNTHESIZER.independence.wrote_artifacts must be an empty array")
		}
		if rdr, has := indep["reviewer_distinct_required"]; has {
			b, ok := rdr.(bool)
			if !ok {
				problems = append(problems, "SYNTHESIZER.independence.reviewer_distinct_required must be a boolean")
			} else {
				reviewerDistinctReq = b
			}
		}
	}

	synthID := strings.TrimSpace(fmt.Sprint(strOrEmpty(sData["synthesizer"])))
	workerID := strings.TrimSpace(opts.WorkerOverride)
	if workerID == "" {
		workerID = strings.TrimSpace(strOrEmpty(sData["worker"]))
	}
	attackerID := strings.TrimSpace(strOrEmpty(sData["attacker"]))
	defenderID := strings.TrimSpace(strOrEmpty(sData["defender"]))
	reviewerID := strings.TrimSpace(strOrEmpty(sData["reviewer"]))
	if reviewerID == "" {
		reviewerID = extractReviewReviewer(opts.PacketDir)
	}

	if isPlaceholderID(synthID) {
		problems = append(problems, "SYNTHESIZER: synthesizer identity is missing or placeholder")
	}
	if isPlaceholderID(workerID) {
		problems = append(problems, "SYNTHESIZER: worker identity is missing or placeholder")
	}

	distinctOK := true
	nSynth := normSynthID(synthID)
	if nSynth != "" {
		if nSynth == normSynthID(workerID) {
			distinctOK = false
			problems = append(problems, fmt.Sprintf("SYNTHESIZER: synthesizer (%s) must differ from worker (%s)", synthID, workerID))
		}
		for _, pw := range extractPacketWriters(opts.PacketDir) {
			if nSynth == normSynthID(pw) {
				distinctOK = false
				problems = append(problems, fmt.Sprintf("SYNTHESIZER: synthesizer (%s) matches packet Writer (%s)", synthID, pw))
			}
		}
		if attackerID != "" && nSynth == normSynthID(attackerID) {
			distinctOK = false
			problems = append(problems, fmt.Sprintf("SYNTHESIZER: synthesizer (%s) must differ from attacker (%s)", synthID, attackerID))
		}
		if defenderID != "" && nSynth == normSynthID(defenderID) {
			distinctOK = false
			problems = append(problems, fmt.Sprintf("SYNTHESIZER: synthesizer (%s) must differ from defender (%s)", synthID, defenderID))
		}
		if reviewerDistinctReq && reviewerID != "" && nSynth == normSynthID(reviewerID) {
			distinctOK = false
			problems = append(problems, fmt.Sprintf("SYNTHESIZER: synthesizer (%s) must differ from reviewer (%s)", synthID, reviewerID))
		}
	}

	// Timestamp ordering
	var attackTS *time.Time
	if aPath != "" {
		if aData, _, err := loadDefendRecord(aPath, "json-attack", "ATTACK"); err == nil {
			if ats, ok := aData["timestamp"].(string); ok {
				if parsed, err2 := ValidateTimestamp(ats); err2 == nil {
					attackTS = &parsed
				}
			}
		}
	}
	if sTS != nil && probesTS != nil && sTS.Before(*probesTS) {
		problems = append(problems, "SYNTHESIZER: timestamp precedes UNCERTAINTY_PROBES timestamp")
	}
	if probesTS != nil && attackTS != nil && probesTS.Before(*attackTS) {
		problems = append(problems, "UNCERTAINTY_PROBES: timestamp precedes ATTACK timestamp")
	}
	if sTS != nil && attackTS != nil && sTS.Before(*attackTS) {
		problems = append(problems, "SYNTHESIZER: timestamp precedes ATTACK timestamp")
	}

	sPS, _ := sData["parse_status"].(string)
	if !validParseStatuses[sPS] {
		problems = append(problems, fmt.Sprintf("SYNTHESIZER: invalid parse_status %v", sData["parse_status"]))
	}
	sVerdict, _ := sData["verdict"].(string)
	if !validSynthVerdicts[sVerdict] {
		problems = append(problems, fmt.Sprintf("SYNTHESIZER: invalid verdict %v", sData["verdict"]))
	}

	finalAttempt := 1
	if runnerRaw, has := sData["runner"]; has && runnerRaw != nil {
		runner, ok := runnerRaw.(map[string]any)
		if !ok {
			problems = append(problems, "SYNTHESIZER: runner must be an object")
		} else {
			if fr, _ := runner["finish_reason"].(string); fr == "length" {
				if sPS != "INFRA_TRUNCATION" {
					problems = append(problems, "SYNTHESIZER: runner.finish_reason=='length' requires parse_status=='INFRA_TRUNCATION'")
				}
				if sVerdict != "UNSCORED" {
					problems = append(problems, "SYNTHESIZER: runner.finish_reason=='length' requires verdict=='UNSCORED'")
				}
			}
			if att, ok := parseIntStrict(runner["attempt"]); ok && att >= 1 {
				finalAttempt = att
			}
		}
	}

	retriesCount := 0
	if retriesRaw, has := sData["retries"]; has && retriesRaw != nil {
		retries, ok := retriesRaw.([]any)
		if !ok {
			problems = append(problems, "SYNTHESIZER: retries must be an array")
		} else {
			retriesCount = len(retries)
			for i, item := range retries {
				rlabel := fmt.Sprintf("SYNTHESIZER.retries[%d]", i)
				r, ok := item.(map[string]any)
				if !ok {
					problems = append(problems, rlabel+": must be an object")
					continue
				}
				act, _ := r["action"].(string)
				if !validRetryActions[act] {
					problems = append(problems, fmt.Sprintf("%s: invalid action %v", rlabel, r["action"]))
				}
				rps, _ := r["parse_status"].(string)
				if !validParseStatuses[rps] || rps == "OK" {
					problems = append(problems, rlabel+": retry parse_status must be a non-OK failure status")
				}
				ratt, ok := parseIntStrict(r["attempt"])
				if !ok || ratt < 1 {
					problems = append(problems, rlabel+": attempt must be integer >= 1")
					continue
				}
				if act == "exhausted" {
					if sPS == "OK" {
						problems = append(problems, rlabel+": action=='exhausted' cannot accompany final parse_status=='OK'")
					}
				} else {
					laterRetry := false
					for j := i + 1; j < len(retries); j++ {
						if r2, ok := retries[j].(map[string]any); ok {
							if att2, ok2 := parseIntStrict(r2["attempt"]); ok2 && att2 > ratt {
								laterRetry = true
								break
							}
						}
					}
					if !laterRetry && finalAttempt <= ratt {
						problems = append(problems, fmt.Sprintf("%s: non-exhausted retry (attempt %d) must be followed by a later attempt", rlabel, ratt))
					}
				}
			}
		}
	}

	if sPS != "OK" && sVerdict != "UNSCORED" {
		problems = append(problems, "SYNTHESIZER: non-OK parse_status requires verdict=='UNSCORED'")
	}

	arb, ok := sData["arbitration"].(map[string]any)
	if !ok {
		problems = append(problems, "SYNTHESIZER: arbitration must be an object")
	} else {
		for _, field := range []string{"weaken_response", "strengthen_response"} {
			v, _ := arb[field].(string)
			if !validResponses[v] {
				problems = append(problems, fmt.Sprintf("SYNTHESIZER.arbitration.%s: invalid response %v", field, arb[field]))
			}
		}
		dtf, _ := arb["deferred_to_framing"].(string)
		if !validDeferredFramings[dtf] {
			problems = append(problems, fmt.Sprintf("SYNTHESIZER.arbitration.deferred_to_framing: invalid value %v", arb["deferred_to_framing"]))
		}
		sd, isBool := arb["split_difference"].(bool)
		if !isBool {
			problems = append(problems, "SYNTHESIZER.arbitration.split_difference must be boolean")
		}
		if ((dtf != "" && dtf != "none") || sd) && sVerdict == "UPHOLD" {
			problems = append(problems, "SYNTHESIZER: deferred_to_framing!='none' or split_difference==true cannot accompany verdict=='UPHOLD'")
		}
	}

	if legsRaw, has := sData["calibration_legs"]; has && legsRaw != nil {
		legs, ok := legsRaw.([]any)
		if !ok {
			problems = append(problems, "SYNTHESIZER: calibration_legs must be an array")
		} else {
			for i, item := range legs {
				llabel := fmt.Sprintf("SYNTHESIZER.calibration_legs[%d]", i)
				leg, ok := item.(map[string]any)
				if !ok {
					problems = append(problems, llabel+": must be an object")
					continue
				}
				lst, _ := leg["status"].(string)
				lkd, _ := leg["keep_drop"].(string)
				lps, _ := leg["parse_status"].(string)
				if !validLegStatuses[lst] {
					problems = append(problems, fmt.Sprintf("%s: invalid status %v", llabel, leg["status"]))
				}
				if !validLegKeepDrop[lkd] {
					problems = append(problems, fmt.Sprintf("%s: invalid keep_drop %v", llabel, leg["keep_drop"]))
				}
				if (lst == "pending" || lst == "skipped") && lkd != "unscored" {
					problems = append(problems, fmt.Sprintf("%s: %s leg must have keep_drop=='unscored'", llabel, lst))
				}
				if lps == "INFRA_TRUNCATION" && (lkd == "keep" || lkd == "drop") {
					problems = append(problems, fmt.Sprintf("%s: INFRA_TRUNCATION leg cannot have keep_drop==%q (use 'tune' or 'unscored')", llabel, lkd))
				}
			}
		}
	}

	return &SynthesisReport{
		HashesChecked: hashesChecked,
		Identities: SynthesisIdentities{
			Attacker:    attackerID,
			Defender:    defenderID,
			Distinct:    distinctOK,
			Reviewer:    reviewerID,
			Synthesizer: synthID,
			Worker:      workerID,
		},
		Ok:            len(problems) == 0,
		ParseStatus:   sPS,
		ProbesVerdict: probesVerdict,
		Problems:      problems,
		RetriesCount:  retriesCount,
		Triggers:      triggers,
		Verdict:       sVerdict,
	}, nil
}

func strOrEmpty(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
