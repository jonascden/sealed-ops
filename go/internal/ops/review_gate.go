package ops

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ReviewGateError is returned when review-gate refuses to run (exit code 4).
type ReviewGateError struct {
	Msg string
}

func (e *ReviewGateError) Error() string { return e.Msg }

var validOps = map[string]bool{
	"<=": true, ">=": true, "<": true, ">": true, "==": true, "!=": true,
}

var promoProseRe = regexp.MustCompile("(?i)\\b(ready to (ship|merge|deploy|promote)|approved for (release|promotion))\\b")

func normalizeVerdict(v string) (string, error) {
	if strings.TrimSpace(v) == "" {
		return "", nil
	}
	n := strings.ToUpper(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(v), "-", "_"), " ", "_"))
	if n != "PASS" && n != "PASS_WITH_NOTES" && n != "FAIL" {
		return "", &ReviewGateError{Msg: fmt.Sprintf("verdict must be one of PASS, PASS_WITH_NOTES, FAIL, got %q", v)}
	}
	return n, nil
}

type exactDec struct {
	rat   *big.Rat
	scale int
	raw   string
}

func parseExactDec(v any) (*exactDec, error) {
	var s string
	switch x := v.(type) {
	case json.Number:
		s = strings.TrimSpace(x.String())
	case string:
		s = strings.TrimSpace(x)
	case float64:
		s = fmt.Sprintf("%g", x)
	case int:
		s = fmt.Sprintf("%d", x)
	case int64:
		s = fmt.Sprintf("%d", x)
	default:
		return nil, &ReviewGateError{Msg: fmt.Sprintf("non-numeric value: %v", v)}
	}
	if s == "" || strings.EqualFold(s, "nan") || strings.Contains(strings.ToLower(s), "inf") {
		return nil, &ReviewGateError{Msg: fmt.Sprintf("non-finite or empty value: %q", s)}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, &ReviewGateError{Msg: fmt.Sprintf("non-numeric value: %q", s)}
	}
	return &exactDec{rat: r, scale: decimalScale(s), raw: s}, nil
}

func decimalScale(s string) int {
	lower := strings.ToLower(s)
	exp := 0
	if idx := strings.IndexByte(lower, 'e'); idx >= 0 {
		var e int
		_, _ = fmt.Sscanf(lower[idx+1:], "%d", &e)
		exp = e
		lower = lower[:idx]
	}
	frac := 0
	if dot := strings.IndexByte(lower, '.'); dot >= 0 {
		frac = len(lower) - dot - 1
	}
	scale := frac - exp
	if scale < 0 {
		return 0
	}
	return scale
}

func formatRat(r *big.Rat, scale int) string {
	s := r.FloatString(scale)
	if scale > 0 && strings.Contains(s, ".") {
		s = strings.TrimRight(s, "0")
		s = strings.TrimRight(s, ".")
	}
	if s == "-0" {
		return "0"
	}
	return s
}

func roundHalfEvenInt(r *big.Rat) *big.Int {
	neg := r.Sign() < 0
	absR := new(big.Rat).Abs(r)
	num := absR.Num()
	den := absR.Denom()
	q, rem := new(big.Int).QuoRem(num, den, new(big.Int))
	twoRem := new(big.Int).Lsh(rem, 1)
	cmp := twoRem.Cmp(den)
	if cmp > 0 || (cmp == 0 && q.Bit(0) == 1) {
		q.Add(q, big.NewInt(1))
	}
	if neg && q.Sign() != 0 {
		q.Neg(q)
	}
	return q
}

func pow10Int(n int) *big.Int {
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
}

func quantizeEqual(a, b *big.Rat, places int) bool {
	factor := new(big.Rat).SetInt(pow10Int(places))
	qa := roundHalfEvenInt(new(big.Rat).Mul(a, factor))
	qb := roundHalfEvenInt(new(big.Rat).Mul(b, factor))
	return qa.Cmp(qb) == 0
}

func roundingMasked(val, lim *big.Rat, passed bool) string {
	if passed || val.Cmp(lim) == 0 {
		return ""
	}
	diff := new(big.Rat).Sub(val, lim)
	diff.Abs(diff)
	if diff.Cmp(big.NewRat(1, 1)) >= 0 {
		return ""
	}
	for places := 0; places <= 6; places++ {
		if quantizeEqual(val, lim, places) {
			return fmt.Sprintf("raw value rounds to the limit at %d decimal place(s)", places)
		}
	}
	return ""
}

// GateSpec describes one machine-readable numeric gate.
type GateSpec struct {
	ID     string `json:"id"`
	Metric string `json:"metric"`
	Op     string `json:"op"`
	Limit  any    `json:"limit"`
}

// GateResult is the evaluation outcome for one gate.
type GateResult struct {
	ID             string  `json:"id"`
	Metric         string  `json:"metric"`
	Op             string  `json:"op"`
	Limit          string  `json:"limit"`
	Value          *string `json:"value"`
	Passed         bool    `json:"passed"`
	Margin         *string `json:"margin"`
	Detail         string  `json:"detail"`
	RoundingMasked bool    `json:"rounding_masked,omitempty"`
}

func decodeJSONUseNumber(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	return dec.Decode(dst)
}

// LoadGates loads gates from a JSON file or a PREREG markdown file.
func LoadGates(path string) ([]GateSpec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	text := string(raw)
	var jsonBytes []byte
	if strings.EqualFold(filepath.Ext(path), ".json") {
		jsonBytes = raw
	} else {
		fence := "\x60\x60\x60"
		fenceRe := regexp.MustCompile("(?s)" + fence + "json-gates\\s*\\n(.*?)\\n?" + fence)
		if m := fenceRe.FindStringSubmatch(text); m != nil {
			jsonBytes = []byte(m[1])
		} else {
			fmRe := regexp.MustCompile("(?s)^---\\s*\\n(.*?)\\n---\\s*\\n")
			found := ""
			if fm := fmRe.FindStringSubmatch(text); fm != nil {
				for _, line := range strings.Split(fm[1], "\n") {
					if strings.HasPrefix(strings.TrimSpace(line), "gates_json:") {
						found = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
						break
					}
				}
			}
			if found == "" {
				return nil, &ReviewGateError{Msg: fmt.Sprintf("no machine-readable gates found in %s", path)}
			}
			jsonBytes = []byte(found)
		}
	}

	var parsed any
	if err := decodeJSONUseNumber(jsonBytes, &parsed); err != nil {
		return nil, &ReviewGateError{Msg: fmt.Sprintf("invalid gates JSON: %v", err)}
	}
	var rawList []any
	switch v := parsed.(type) {
	case []any:
		rawList = v
	case map[string]any:
		arr, ok := v["gates"].([]any)
		if !ok {
			return nil, &ReviewGateError{Msg: "gates must be a non-empty list"}
		}
		rawList = arr
	default:
		return nil, &ReviewGateError{Msg: "gates must be a non-empty list"}
	}
	if len(rawList) == 0 {
		return nil, &ReviewGateError{Msg: "gates must be a non-empty list"}
	}
	gates := make([]GateSpec, 0, len(rawList))
	for i, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, &ReviewGateError{Msg: fmt.Sprintf("gate %d must be an object", i+1)}
		}
		metric, _ := m["metric"].(string)
		op, _ := m["op"].(string)
		lim, hasLim := m["limit"]
		if metric == "" || op == "" || !hasLim {
			return nil, &ReviewGateError{Msg: fmt.Sprintf("gate missing metric/op/limit: %v", m)}
		}
		if !validOps[op] {
			return nil, &ReviewGateError{Msg: fmt.Sprintf("unsupported operator %q", op)}
		}
		gid, _ := m["id"].(string)
		if gid == "" {
			gid = fmt.Sprintf("gate-%d", i+1)
		}
		gates = append(gates, GateSpec{ID: gid, Metric: metric, Op: op, Limit: lim})
	}
	return gates, nil
}

func lookupMetric(metrics map[string]any, dotted string) (any, bool) {
	var cur any = metrics
	for _, part := range strings.Split(dotted, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		val, exists := m[part]
		if !exists {
			return nil, false
		}
		cur = val
	}
	return cur, true
}

func evalOp(op string, val, lim *big.Rat) bool {
	cmp := val.Cmp(lim)
	switch op {
	case "<=":
		return cmp <= 0
	case ">=":
		return cmp >= 0
	case "<":
		return cmp < 0
	case ">":
		return cmp > 0
	case "==":
		return cmp == 0
	case "!=":
		return cmp != 0
	default:
		return false
	}
}

func calcMargin(op string, val, lim *big.Rat) *big.Rat {
	switch op {
	case "<=", "<":
		return new(big.Rat).Sub(lim, val)
	case ">=", ">":
		return new(big.Rat).Sub(val, lim)
	case "!=":
		return new(big.Rat).Abs(new(big.Rat).Sub(val, lim))
	default:
		d := new(big.Rat).Abs(new(big.Rat).Sub(val, lim))
		return d.Neg(d)
	}
}

// ReviewGateResult is returned by RunReviewGate.
type ReviewGateResult struct {
	Writer        string       `json:"writer"`
	Reviewer      string       `json:"reviewer"`
	Independent   bool         `json:"independent"`
	TiebreakUsed  bool         `json:"tiebreak_used"`
	MetricsSHA256 string       `json:"metrics_sha256"`
	PreregSHA256  *string      `json:"prereg_sha256"`
	GatesSHA256   string       `json:"gates_sha256"`
	Gates         []GateResult `json:"gates"`
	GatesPassed  bool         `json:"gates_passed"`
	Verdict      string       `json:"verdict"`
	ReviewMD     string       `json:"-"`
	Out          *string      `json:"out"`
}

// ReviewGateOptions holds parameters for RunReviewGate.
type ReviewGateOptions struct {
	MetricsPath       string
	GatesPath         string
	Writer            string
	Reviewer          string
	WriterVerdict     string
	ReviewerVerdict   string
	Tiebreaker        string
	TiebreakerVerdict string
	ResultProse       string
	PreregPath        string
	OutPath           string
	Force             bool
}

// RunReviewGate evaluates raw metrics against preregistered gates and emits REVIEW.md.
func RunReviewGate(opts ReviewGateOptions) (*ReviewGateResult, error) {
	writerN := strings.TrimSpace(opts.Writer)
	reviewerN := strings.TrimSpace(opts.Reviewer)
	if writerN == "" || reviewerN == "" {
		return nil, &ReviewGateError{Msg: "writer and reviewer names are required"}
	}
	if strings.EqualFold(writerN, reviewerN) {
		return nil, &ReviewGateError{Msg: fmt.Sprintf("self-review rejected: writer and reviewer are both %q", writerN)}
	}

	wv, err := normalizeVerdict(opts.WriterVerdict)
	if err != nil {
		return nil, err
	}
	rv, err := normalizeVerdict(opts.ReviewerVerdict)
	if err != nil {
		return nil, err
	}
	tv, err := normalizeVerdict(opts.TiebreakerVerdict)
	if err != nil {
		return nil, err
	}

	mBytes, err := os.ReadFile(opts.MetricsPath)
	if err != nil {
		return nil, err
	}
	var metrics map[string]any
	if err := decodeJSONUseNumber(mBytes, &metrics); err != nil || metrics == nil {
		return nil, &ReviewGateError{Msg: "METRICS.json must be a JSON object"}
	}

	gates, err := LoadGates(opts.GatesPath)
	if err != nil {
		return nil, err
	}
	metricsSHA, err := HashFile(opts.MetricsPath, "sha256")
	if err != nil {
		return nil, err
	}
	gatesSHA, err := HashFile(opts.GatesPath, "sha256")
	if err != nil {
		return nil, err
	}
	var preregSHAPtr *string
	effPrereg := strings.TrimSpace(opts.PreregPath)
	if effPrereg == "" {
		if strings.EqualFold(filepath.Ext(opts.GatesPath), ".md") {
			effPrereg = opts.GatesPath
		} else {
			cand := filepath.Join(filepath.Dir(opts.MetricsPath), "PREREG.md")
			if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
				effPrereg = cand
			}
		}
	}
	if effPrereg != "" {
		if st, serr := os.Stat(effPrereg); serr == nil && !st.IsDir() {
			psha, herr := HashFile(effPrereg, "sha256")
			if herr != nil {
				return nil, herr
			}
			preregSHAPtr = &psha
		}
	}

	gateResults := make([]GateResult, 0, len(gates))
	gatesPass := true
	anyMasked := false
	for _, g := range gates {
		limDec, err := parseExactDec(g.Limit)
		if err != nil {
			return nil, err
		}
		gr := GateResult{ID: g.ID, Metric: g.Metric, Op: g.Op, Limit: limDec.raw}
		rawVal, ok := lookupMetric(metrics, g.Metric)
		if !ok {
			gr.Passed = false
			gr.Detail = fmt.Sprintf("metric missing or non-numeric: %s", g.Metric)
			gatesPass = false
			gateResults = append(gateResults, gr)
			continue
		}
		valDec, err := parseExactDec(rawVal)
		if err != nil {
			gr.Passed = false
			gr.Detail = fmt.Sprintf("metric missing or non-numeric: %v", err)
			gatesPass = false
			gateResults = append(gateResults, gr)
			continue
		}
		passed := evalOp(g.Op, valDec.rat, limDec.rat)
		margin := calcMargin(g.Op, valDec.rat, limDec.rat)
		scale := valDec.scale
		if limDec.scale > scale {
			scale = limDec.scale
		}
		valStr := valDec.raw
		marginStr := formatRat(margin, scale)
		gr.Value = &valStr
		gr.Margin = &marginStr
		gr.Passed = passed
		if passed {
			gr.Detail = "ok"
		} else {
			gatesPass = false
			gr.Detail = "gate failed on raw unrounded value"
		}
		if masked := roundingMasked(valDec.rat, limDec.rat, passed); masked != "" {
			gr.RoundingMasked = true
			gr.Detail = "rounding-masked boundary failure: " + masked
			anyMasked = true
		}
		gateResults = append(gateResults, gr)
	}

	var notes []string
	tiebreakUsed := false
	decision := "PASS"
	switch {
	case wv == "" && rv == "":
		decision = "PASS"
		notes = append(notes, "no party verdicts supplied; decision derived from numeric gates only")
	case rv == "":
		decision = wv
		notes = append(notes, "no reviewer verdict supplied; numeric gates decide")
	case wv == "" || wv == rv:
		decision = rv
	default:
		tb := strings.TrimSpace(opts.Tiebreaker)
		if tb == "" || tv == "" {
			return nil, &ReviewGateError{Msg: fmt.Sprintf("writer verdict %s disagrees with reviewer verdict %s; a third-party tiebreaker (--tiebreaker and --tiebreaker-verdict) is required", wv, rv)}
		}
		if strings.EqualFold(tb, writerN) || strings.EqualFold(tb, reviewerN) {
			return nil, &ReviewGateError{Msg: "tiebreaker must be a third party, distinct from writer and reviewer"}
		}
		tiebreakUsed = true
		decision = tv
		notes = append(notes, fmt.Sprintf("disagreement %s vs %s resolved by third-party tiebreaker %s: %s", wv, rv, tb, tv))
	}

	if !gatesPass && decision != "FAIL" {
		notes = append(notes, fmt.Sprintf("numeric gates failed; verdict downgraded from %s to FAIL", decision))
		decision = "FAIL"
	}

	var proseFlags []string
	if opts.ResultProse != "" {
		pdata, err := os.ReadFile(opts.ResultProse)
		if err != nil {
			return nil, err
		}
		for _, r := range gateResults {
			if r.RoundingMasked {
				proseFlags = append(proseFlags, fmt.Sprintf("%s: %s", r.ID, r.Detail))
			}
		}
		if promoProseRe.Match(pdata) {
			proseFlags = append(proseFlags, "prose claims promotion readiness on a REVIEW_ONLY candidate")
			if decision == "PASS" {
				decision = "PASS_WITH_NOTES"
			}
		}
	}
	if anyMasked && decision == "PASS" {
		decision = "PASS_WITH_NOTES"
	}

	passedCount := 0
	for _, r := range gateResults {
		if r.Passed {
			passedCount++
		}
	}
	wLine := "- Writer: " + writerN
	if wv != "" {
		wLine += fmt.Sprintf(" (claimed %s)", wv)
	}
	rLine := "- Reviewer: " + reviewerN
	if rv != "" {
		rLine += fmt.Sprintf(" (verdict %s)", rv)
	}
	lines := []string{
		ReviewOnlyHeader,
		"",
		"# Independent Review",
		"",
		wLine,
		rLine,
		"- writer != reviewer: confirmed",
		"- METRICS_SHA256: " + metricsSHA,
	}
	if preregSHAPtr != nil {
		lines = append(lines, "- PREREG_SHA256: "+*preregSHAPtr)
	}
	lines = append(lines, "- GATES_SHA256: "+gatesSHA)
	if tiebreakUsed {
		lines = append(lines, fmt.Sprintf("- Tiebreaker: %s (verdict %s)", strings.TrimSpace(opts.Tiebreaker), tv))
	}
	lines = append(lines,
		fmt.Sprintf("- Numeric gates passed: %d/%d", passedCount, len(gateResults)),
		"",
		"## Gate Results (raw unrounded values)",
		"",
		"| GATE | METRIC | RAW VALUE | OP | LIMIT | MARGIN | RESULT |",
		"| --- | --- | --- | --- | --- | --- | --- |",
	)
	for _, r := range gateResults {
		v := "null"
		if r.Value != nil {
			v = *r.Value
		}
		m := "null"
		if r.Margin != nil {
			m = *r.Margin
		}
		resLabel := "FAIL"
		if r.Passed {
			resLabel = "PASS"
		}
		lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |", r.ID, r.Metric, v, r.Op, r.Limit, m, resLabel))
	}
	if !gatesPass || len(proseFlags) > 0 || len(notes) > 0 {
		lines = append(lines, "", "## Notes", "")
		for _, r := range gateResults {
			if !r.Passed {
				lines = append(lines, fmt.Sprintf("- %s: %s", r.ID, r.Detail))
			}
		}
		for _, p := range proseFlags {
			lines = append(lines, "- "+p)
		}
		for _, n := range notes {
			lines = append(lines, "- "+n)
		}
	}
	lines = append(lines,
		"",
		"## Verdict",
		"",
		"VERDICT: "+decision,
		"",
		"This review clears or blocks technical gates only. Promotion, release, or deployment requires explicit human approval.",
		"",
	)
	reviewMD := strings.Join(lines, "\n")

	var outPtr *string
	if opts.OutPath != "" {
		if _, err := os.Stat(opts.OutPath); err == nil && !opts.Force {
			return nil, &ReviewGateError{Msg: fmt.Sprintf("%s already exists; reviews are immutable, write a new versioned file", opts.OutPath)}
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Clean(opts.OutPath)), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(opts.OutPath, []byte(reviewMD), 0o644); err != nil {
			return nil, err
		}
		o := opts.OutPath
		outPtr = &o
	}

	return &ReviewGateResult{
		Writer:       writerN,
		Reviewer:     reviewerN,
		Independent:  true,
		TiebreakUsed:  tiebreakUsed,
		MetricsSHA256: metricsSHA,
		PreregSHA256:  preregSHAPtr,
		GatesSHA256:   gatesSHA,
		Gates:         gateResults,
		GatesPassed:  gatesPass,
		Verdict:      decision,
		ReviewMD:     reviewMD,
		Out:          outPtr,
	}, nil
}
