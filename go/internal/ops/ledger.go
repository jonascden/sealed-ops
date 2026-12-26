package ops

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	LedgerHeader    = "| TIMESTAMP | JOB_ID | OWNER | STATUS | NOTES | PREV_SHA256 | ROW_SHA256 |"
	LedgerSeparator = "| --- | --- | --- | --- | --- | --- | --- |"
	GenesisHash     = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	ledgerColumns  = [7]string{"TIMESTAMP", "JOB_ID", "OWNER", "STATUS", "NOTES", "PREV_SHA256", "ROW_SHA256"}
	timestampRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$`)
	jobIDRe        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]*$`)
	ledgerSuffixes = []string{"-CLOSEOUT", "-SUPERSEDED"}
)

// LedgerRefusalError is returned when an append is refused (exit code 3).
type LedgerRefusalError struct {
	Msg string
}

func (e *LedgerRefusalError) Error() string { return e.Msg }

func defaultForbiddenPatterns() []*regexp.Regexp {
	// Personal home-directory paths assembled at runtime so source contains no literals.
	homePathPat := "(?:" + "/" + "Users/|" + "/" + "home/|[A-Za-z]:" + "\\\\" + "Users" + "\\\\" + ")"
	raw := []string{
		"(?i)\\b(?:api[_-]?key|secret|password|passwd|token)\\s*[:=]\\s*\\S+",
		"\\bsk-[A-Za-z0-9_-]{16,}",
		"\\bxai-[A-Za-z0-9]{16,}",
		"\\bgh[pousr]_[A-Za-z0-9]{20,}",
		"\\bAKIA[0-9A-Z]{16}\\b",
		"-----BEGIN [A-Z ]*PRIVATE KEY-----",
		homePathPat,
	}
	out := make([]*regexp.Regexp, 0, len(raw))
	for _, p := range raw {
		out = append(out, regexp.MustCompile(p))
	}
	return out
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
}

var ipv4CandidateRe = regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`)

func containsForbiddenIPv4(s string, privateOnly bool) bool {
	locs := ipv4CandidateRe.FindAllStringIndex(s, -1)
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start > 0 && isIdentChar(s[start-1]) {
			continue
		}
		if end < len(s) && isIdentChar(s[end]) {
			continue
		}
		parts := strings.Split(s[start:end], ".")
		if len(parts) != 4 {
			continue
		}
		var oct [4]int
		valid := true
		for i, p := range parts {
			if len(p) > 1 && p[0] == '0' {
				valid = false
				break
			}
			v, err := strconv.Atoi(p)
			if err != nil || v < 0 || v > 255 {
				valid = false
				break
			}
			oct[i] = v
		}
		if !valid {
			continue
		}
		if !privateOnly {
			return true
		}
		if oct[0] == 10 || oct[0] == 127 ||
			(oct[0] == 172 && oct[1] >= 16 && oct[1] <= 31) ||
			(oct[0] == 192 && oct[1] == 168) {
			return true
		}
	}
	return false
}

// ValidateTimestamp verifies UTC ISO-8601 ending in Z and that it is a real calendar time.
func ValidateTimestamp(ts string) (time.Time, error) {
	if !timestampRe.MatchString(ts) {
		return time.Time{}, &LedgerRefusalError{Msg: fmt.Sprintf("timestamp must be UTC ISO-8601 ending in Z, got %q", ts)}
	}
	layout := "2006-01-02T15:04:05Z"
	if strings.Contains(ts, ".") {
		layout = "2006-01-02T15:04:05.999999Z"
	}
	t, err := time.Parse(layout, ts)
	if err != nil {
		return time.Time{}, &LedgerRefusalError{Msg: fmt.Sprintf("timestamp is not a real date/time: %q", ts)}
	}
	return t.UTC(), nil
}

func splitRow(line string) ([]string, bool) {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "|") || !strings.HasSuffix(s, "|") {
		return nil, false
	}
	parts := strings.Split(s[1:len(s)-1], "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts, true
}

func isSepCell(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '-' && s[i] != ':' {
			return false
		}
	}
	return true
}

// LedgerRow represents one parsed row from a ledger.
type LedgerRow struct {
	Line       int
	Timestamp  string
	JobID      string
	Owner      string
	Status     string
	Notes      string
	PrevSHA256 string
	RowSHA256  string
	Raw        string
}

// ComputeRowHash computes the canonical chained SHA-256 over prev_sha256 + LF + 5-col canonical row.
func ComputeRowHash(prevSHA256, ts, jobID, owner, status, notes string) string {
	canonical := fmt.Sprintf("| %s | %s | %s | %s | %s |", ts, jobID, owner, status, notes)
	sum := sha256.Sum256([]byte(prevSHA256 + "\n" + canonical))
	return hex.EncodeToString(sum[:])
}

func parseLedger(text string) []LedgerRow {
	var rows []LedgerRow
	for idx, line := range strings.Split(text, "\n") {
		cells, ok := splitRow(line)
		if !ok || len(cells) != 7 {
			continue
		}
		if cells[0] == "TIMESTAMP" || isSepCell(cells[0]) {
			continue
		}
		rows = append(rows, LedgerRow{
			Line:       idx + 1,
			Timestamp:  cells[0],
			JobID:      cells[1],
			Owner:      cells[2],
			Status:     cells[3],
			Notes:      cells[4],
			PrevSHA256: cells[5],
			RowSHA256:  cells[6],
			Raw:        line,
		})
	}
	return rows
}

func baseJobID(jobID string) string {
	for _, suf := range ledgerSuffixes {
		if strings.HasSuffix(jobID, suf) {
			return strings.TrimSuffix(jobID, suf)
		}
	}
	return jobID
}

func hasLedgerSuffix(jobID string) bool {
	return baseJobID(jobID) != jobID
}

func cleanCell(name, value string) (string, error) {
	if strings.ContainsAny(value, "\r\n") {
		return "", &LedgerRefusalError{Msg: fmt.Sprintf("%s contains CR or LF; rows must be single LF-terminated lines", name)}
	}
	if strings.Contains(value, "|") {
		return "", &LedgerRefusalError{Msg: fmt.Sprintf("%s contains '|', which would break the table", name)}
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", &LedgerRefusalError{Msg: fmt.Sprintf("%s must not be empty", name)}
	}
	return value, nil
}

func checkForbidden(values, extra []string, forbidIPs bool) error {
	pats := defaultForbiddenPatterns()
	for _, p := range extra {
		re, err := regexp.Compile(p)
		if err != nil {
			return fmt.Errorf("invalid --forbid regex %q: %w", p, err)
		}
		pats = append(pats, re)
	}
	for _, val := range values {
		if containsForbiddenIPv4(val, !forbidIPs) {
			return &LedgerRefusalError{Msg: "forbidden IPv4 address matched; refusing to append"}
		}
		for _, re := range pats {
			if re.MatchString(val) {
				return &LedgerRefusalError{Msg: fmt.Sprintf("forbidden token matched pattern %q; refusing to append", re.String())}
			}
		}
	}
	return nil
}

// AppendResult is returned by AppendRow.
type AppendResult struct {
	Ledger       string `json:"ledger"`
	Line         int    `json:"line"`
	Row          string `json:"row"`
	PrevSHA256   string `json:"prev_sha256"`
	RowSHA256    string `json:"row_sha256"`
	LedgerSHA256 string `json:"ledger_sha256"`
}

// AppendRow appends a single validated row to ledger under an exclusive local file lock.
func AppendRow(ledgerPath, jobID, owner, status, notes, timestamp string, requiresLogged, forbid []string, forbidIPs bool) (*AppendResult, error) {
	ts := timestamp
	if ts == "" {
		ts = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	} else {
		if _, err := ValidateTimestamp(ts); err != nil {
			return nil, err
		}
	}
	var err error
	jobID, err = cleanCell("JOB_ID", jobID)
	if err != nil {
		return nil, err
	}
	owner, err = cleanCell("OWNER", owner)
	if err != nil {
		return nil, err
	}
	status, err = cleanCell("STATUS", status)
	if err != nil {
		return nil, err
	}
	status = strings.ToUpper(status)
	if strings.TrimSpace(notes) == "" {
		notes = "-"
	} else {
		notes, err = cleanCell("NOTES", notes)
		if err != nil {
			return nil, err
		}
	}
	if !jobIDRe.MatchString(jobID) {
		return nil, &LedgerRefusalError{Msg: fmt.Sprintf("JOB_ID has invalid characters: %q", jobID)}
	}
	for _, dep := range requiresLogged {
		if _, err := cleanCell("--requires-logged", dep); err != nil {
			return nil, err
		}
	}
	if err := checkForbidden([]string{jobID, owner, status, notes}, forbid, forbidIPs); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(filepath.Dir(filepath.Clean(ledgerPath)), 0o755); err != nil {
		return nil, err
	}
	lock, err := AcquireFileLock(ledgerPath+".lock", -1)
	if err != nil {
		return nil, err
	}
	defer lock.Release()

	existing, err := os.ReadFile(ledgerPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if bytes.Contains(existing, []byte{'\r'}) {
		return nil, &LedgerRefusalError{Msg: "existing ledger contains CR bytes; refusing to append"}
	}
	rows := parseLedger(string(existing))
	ids := make(map[string]bool, len(rows))
	for _, r := range rows {
		ids[r.JobID] = true
	}
	if ids[jobID] {
		return nil, &LedgerRefusalError{Msg: fmt.Sprintf("JOB_ID %q is already on the ledger (append-only idempotency)", jobID)}
	}
	base := baseJobID(jobID)
	if base != jobID && !ids[base] {
		return nil, &LedgerRefusalError{Msg: fmt.Sprintf("%q references %q, which is not on the ledger", jobID, base)}
	}
	for _, dep := range requiresLogged {
		if !ids[dep] {
			return nil, &LedgerRefusalError{Msg: fmt.Sprintf("close-out gate: required row %q is not on the ledger; refusing to log %q", dep, jobID)}
		}
	}

	prevSHA := GenesisHash
	if len(rows) > 0 {
		prevSHA = rows[len(rows)-1].RowSHA256
		if !hex64Re.MatchString(prevSHA) {
			return nil, &LedgerRefusalError{Msg: fmt.Sprintf("existing ledger tail has invalid ROW_SHA256: %q", prevSHA)}
		}
	}
	rowSHA := ComputeRowHash(prevSHA, ts, jobID, owner, status, notes)

	var payload bytes.Buffer
	if len(existing) == 0 {
		payload.WriteString(LedgerHeader + "\n" + LedgerSeparator + "\n")
	} else if existing[len(existing)-1] != '\n' {
		payload.WriteByte('\n')
	}
	row := fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s |", ts, jobID, owner, status, notes, prevSHA, rowSHA)
	payload.WriteString(row + "\n")

	f, err := os.OpenFile(ledgerPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(payload.Bytes()); err != nil {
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

	finalBytes, err := os.ReadFile(ledgerPath)
	if err != nil {
		return nil, err
	}
	ledgerSum := sha256.Sum256(finalBytes)
	return &AppendResult{
		Ledger:       ledgerPath,
		Line:         bytes.Count(finalBytes, []byte{'\n'}),
		Row:          row,
		PrevSHA256:   prevSHA,
		RowSHA256:    rowSHA,
		LedgerSHA256: hex.EncodeToString(ledgerSum[:]),
	}, nil
}

// LedgerVerifyReport is returned by VerifyLedger.
type LedgerVerifyReport struct {
	Ledger       string   `json:"ledger"`
	OK           bool     `json:"ok"`
	Rows         int      `json:"rows"`
	HeadSHA256   *string  `json:"head_sha256"`
	LedgerSHA256 *string  `json:"ledger_sha256"`
	Problems     []string `json:"problems"`
}

// VerifyLedger performs a strictly read-only integrity and hash-chain audit of a ledger.
func VerifyLedger(ledgerPath string) *LedgerVerifyReport {
	return VerifyLedgerWithHead(ledgerPath, "")
}

// VerifyLedgerWithHead verifies ledger structure, hash-chain continuity, and optional expected head hash.
func VerifyLedgerWithHead(ledgerPath, expectedHead string) *LedgerVerifyReport {
	rep := &LedgerVerifyReport{
		Ledger:   ledgerPath,
		OK:       false,
		Problems: []string{},
	}
	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		rep.Problems = append(rep.Problems, "ledger file not found: "+ledgerPath)
		return rep
	}
	sum := sha256.Sum256(raw)
	sumHex := hex.EncodeToString(sum[:])
	rep.LedgerSHA256 = &sumHex

	if cr := bytes.Count(raw, []byte{'\r'}); cr > 0 {
		rep.Problems = append(rep.Problems, fmt.Sprintf("ledger contains %d CR byte(s); LF-only required", cr))
	}
	if !utf8.Valid(raw) {
		rep.Problems = append(rep.Problems, "ledger is not valid UTF-8")
		return rep
	}
	text := string(raw)
	if strings.TrimSpace(text) == "" {
		rep.Problems = append(rep.Problems, "ledger is empty")
		return rep
	}
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	} else if !strings.HasSuffix(text, "\n") {
		rep.Problems = append(rep.Problems, "ledger does not end with a newline")
	}

	seenHeader := false
	seenSep := false
	seenIDs := make(map[string]bool)
	rowCount := 0
	expectedPrev := GenesisHash
	var headSHA string

	for i, line := range lines {
		lineno := i + 1
		if strings.TrimSpace(line) == "" {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: blank line inside ledger table", lineno))
			continue
		}
		cells, ok := splitRow(line)
		if !ok || len(cells) != 7 {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: malformed table row (expected 7 columns)", lineno))
			continue
		}
		if !seenHeader {
			for ci := 0; ci < 7; ci++ {
				if cells[ci] != ledgerColumns[ci] {
					rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: expected header %q", lineno, LedgerHeader))
					break
				}
			}
			seenHeader = true
			continue
		}
		if !seenSep {
			for ci := 0; ci < 7; ci++ {
				if !isSepCell(cells[ci]) {
					rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: expected markdown separator row", lineno))
					break
				}
			}
			seenSep = true
			continue
		}
		ts, jid, owner, status, notes, prevSHA, rowSHA := cells[0], cells[1], cells[2], cells[3], cells[4], cells[5], cells[6]
		if _, err := ValidateTimestamp(ts); err != nil {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: %v", lineno, err))
		}
		if !jobIDRe.MatchString(jid) {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: invalid JOB_ID %q", lineno, jid))
		}
		if owner == "" {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: empty OWNER", lineno))
		}
		if status == "" {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: empty STATUS", lineno))
		}
		if notes == "" {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: empty NOTES", lineno))
		}
		if seenIDs[jid] {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: duplicate JOB_ID %q", lineno, jid))
		}
		base := baseJobID(jid)
		if base != jid && !seenIDs[base] {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: %q references %q, which does not appear earlier", lineno, jid, base))
		}
		if !hex64Re.MatchString(prevSHA) {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: invalid PREV_SHA256 %q", lineno, prevSHA))
		} else if prevSHA != expectedPrev {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: hash chain broken (PREV_SHA256=%s, expected %s)", lineno, prevSHA, expectedPrev))
		}
		recomputed := ComputeRowHash(prevSHA, ts, jid, owner, status, notes)
		if !hex64Re.MatchString(rowSHA) {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: invalid ROW_SHA256 %q", lineno, rowSHA))
		} else if rowSHA != recomputed {
			rep.Problems = append(rep.Problems, fmt.Sprintf("line %d: ROW_SHA256 mismatch (recorded %s, recomputed %s)", lineno, rowSHA, recomputed))
		}
		expectedPrev = rowSHA
		headSHA = rowSHA
		seenIDs[jid] = true
		rowCount++
	}
	if !seenHeader || !seenSep {
		rep.Problems = append(rep.Problems, "ledger missing header or separator row")
	}
	rep.Rows = rowCount
	if headSHA != "" {
		h := headSHA
		rep.HeadSHA256 = &h
	}
	if strings.TrimSpace(expectedHead) != "" {
		exp := strings.ToLower(strings.TrimSpace(expectedHead))
		if !hex64Re.MatchString(exp) {
			rep.Problems = append(rep.Problems, fmt.Sprintf("invalid --expected-head value: %q", expectedHead))
		} else if headSHA != exp {
			rep.Problems = append(rep.Problems, fmt.Sprintf("expected head mismatch: expected %s, got %s", exp, headSHA))
		}
	}
	rep.OK = len(rep.Problems) == 0
	return rep
}

// PreregResult is returned by PreregCommit.
type PreregResult struct {
	JobID        string  `json:"job_id"`
	Prereg       string  `json:"prereg"`
	PreregSHA256 string  `json:"prereg_sha256"`
	Gates        *string `json:"gates,omitempty"`
	GatesSHA256  *string `json:"gates_sha256,omitempty"`
	Ledger       string  `json:"ledger"`
	Line         int     `json:"line"`
	PrevSHA256   string  `json:"prev_sha256"`
	RowSHA256    string  `json:"row_sha256"`
	LedgerSHA256 string  `json:"ledger_sha256"`
}

// PreregCommit hashes PREREG.md (and optional gates.json) and appends a PREREG row to the ledger.
func PreregCommit(preregPath, ledgerPath, jobID, owner, gatesPath, notes, timestamp string) (*PreregResult, error) {
	st, err := os.Stat(preregPath)
	if err != nil || st.IsDir() {
		return nil, fmt.Errorf("prereg file not found: %s", preregPath)
	}
	preregSHA, err := HashFile(preregPath, "sha256")
	if err != nil {
		return nil, err
	}
	parts := []string{"prereg_sha256=" + preregSHA}
	var gatesPtr, gatesSHAPtr *string
	if strings.TrimSpace(gatesPath) != "" {
		gst, gerr := os.Stat(gatesPath)
		if gerr != nil || gst.IsDir() {
			return nil, fmt.Errorf("gates file not found: %s", gatesPath)
		}
		gsha, herr := HashFile(gatesPath, "sha256")
		if herr != nil {
			return nil, herr
		}
		gp := gatesPath
		gatesPtr = &gp
		gatesSHAPtr = &gsha
		parts = append(parts, "gates_sha256="+gsha)
	}
	if trimmed := strings.TrimSpace(notes); trimmed != "" && trimmed != "-" {
		parts = append(parts, trimmed)
	}
	res, err := AppendRow(ledgerPath, jobID, owner, "PREREG", strings.Join(parts, "; "), timestamp, nil, nil, false)
	if err != nil {
		return nil, err
	}
	return &PreregResult{
		JobID:        jobID,
		Prereg:       preregPath,
		PreregSHA256: preregSHA,
		Gates:        gatesPtr,
		GatesSHA256:  gatesSHAPtr,
		Ledger:       res.Ledger,
		Line:         res.Line,
		PrevSHA256:   res.PrevSHA256,
		RowSHA256:    res.RowSHA256,
		LedgerSHA256: res.LedgerSHA256,
	}, nil
}

// QueueAuditReport summarizes queue hygiene findings.
type QueueAuditReport struct {
	Queue         string   `json:"queue"`
	QueueSHA256   string   `json:"queue_sha256"`
	Items         int      `json:"items"`
	Duplicate     []string `json:"duplicate"`
	Stale         []string `json:"stale"`
	AlreadyClosed []string `json:"already_closed"`
	NotOnLedger   []string `json:"not_on_ledger"`
	Clean         bool     `json:"clean"`
}

// RulingsIndexResult is returned by BuildRulingsIndex.
type RulingsIndexResult struct {
	Rulings      int               `json:"rulings"`
	Active       int               `json:"active"`
	LedgerSHA256 string            `json:"ledger_sha256"`
	Index        string            `json:"-"`
	Out          *string           `json:"out"`
	QueueAudit   *QueueAuditReport `json:"queue_audit"`
}

// BuildRulingsIndex extracts RULING rows and audits an optional queue without mutating either.
func BuildRulingsIndex(ledgerPath, outPath, queuePath string, staleDays float64, now time.Time) (*RulingsIndexResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ledgerBytes, err := os.ReadFile(ledgerPath)
	if err != nil {
		return nil, err
	}
	rows := parseLedger(string(ledgerBytes))
	var rulings []LedgerRow
	superseded := make(map[string]bool)
	for _, r := range rows {
		if strings.HasSuffix(r.JobID, "-SUPERSEDED") {
			superseded[baseJobID(r.JobID)] = true
		}
		if !hasLedgerSuffix(r.JobID) && (r.Status == "RULING" || strings.HasPrefix(r.JobID, "RULING")) {
			rulings = append(rulings, r)
		}
	}
	sum := sha256.Sum256(ledgerBytes)
	ledgerSHA := hex.EncodeToString(sum[:])

	var lines []string
	lines = append(lines,
		"# Rulings Index",
		"",
		"Derived, read-only extract of the append-only ledger. Do not edit; regenerate instead.",
		"",
		"- Ledger: "+filepath.Base(ledgerPath),
		"- Ledger SHA-256: "+ledgerSHA,
		fmt.Sprintf("- Rulings found: %d", len(rulings)),
		"",
		"| LINE | TIMESTAMP | RULING_ID | OWNER | STATE | NOTES |",
		"| --- | --- | --- | --- | --- | --- |",
	)
	activeCount := 0
	for _, r := range rulings {
		state := "ACTIVE"
		if superseded[r.JobID] {
			state = "SUPERSEDED"
		} else {
			activeCount++
		}
		lines = append(lines, fmt.Sprintf("| %d | %s | %s | %s | %s | %s |", r.Line, r.Timestamp, r.JobID, r.Owner, state, r.Notes))
	}
	lines = append(lines, "")

	var audit *QueueAuditReport
	if queuePath != "" {
		qbytes, err := os.ReadFile(queuePath)
		if err != nil {
			return nil, err
		}
		var rawQ any
		if err := json.Unmarshal(qbytes, &rawQ); err != nil {
			return nil, err
		}
		var items []any
		switch v := rawQ.(type) {
		case []any:
			items = v
		case map[string]any:
			arr, ok := v["items"].([]any)
			if !ok {
				return nil, fmt.Errorf("queue object must contain an 'items' list")
			}
			items = arr
		default:
			return nil, fmt.Errorf("queue must be a JSON list or an object with an 'items' list")
		}
		closed := make(map[string]bool)
		ledgerIDs := make(map[string]bool)
		for _, r := range rows {
			b := baseJobID(r.JobID)
			ledgerIDs[b] = true
			if strings.HasSuffix(r.JobID, "-CLOSEOUT") {
				closed[b] = true
			}
			if r.Status == "CLOSED" || r.Status == "DONE" || r.Status == "RETIRED" {
				closed[r.JobID] = true
			}
		}
		seen := make(map[string]int)
		staleSet := make(map[string]bool)
		closedSet := make(map[string]bool)
		unknownSet := make(map[string]bool)
		staleDur := time.Duration(staleDays * float64(24*time.Hour))
		for _, item := range items {
			jid := ""
			status := ""
			updated := ""
			switch m := item.(type) {
			case map[string]any:
				if s, ok := m["job_id"].(string); ok {
					jid = strings.TrimSpace(s)
				}
				if s, ok := m["status"].(string); ok {
					status = strings.ToUpper(strings.TrimSpace(s))
				}
				if s, ok := m["updated"].(string); ok {
					updated = strings.TrimSpace(s)
				}
			case string:
				jid = strings.TrimSpace(m)
			}
			seen[jid]++
			if closed[jid] && status != "CLOSED" && status != "DONE" && status != "RETIRED" {
				closedSet[jid] = true
			}
			if jid != "" && !ledgerIDs[jid] {
				unknownSet[jid] = true
			}
			if status == "STALE" || status == "RETIRED" || status == "EXPIRED" {
				staleSet[jid] = true
			} else if updated != "" && status != "CLOSED" && status != "DONE" {
				if dt, err := ValidateTimestamp(updated); err == nil && now.Sub(dt) > staleDur {
					staleSet[jid] = true
				}
			}
		}
		dup := []string{}
		for j, n := range seen {
			if n > 1 {
				dup = append(dup, j)
			}
		}
		sort.Strings(dup)
		stale := mapKeysSorted(staleSet)
		alreadyClosed := mapKeysSorted(closedSet)
		notOnLedger := mapKeysSorted(unknownSet)
		qsum := sha256.Sum256(qbytes)
		audit = &QueueAuditReport{
			Queue:         queuePath,
			QueueSHA256:   hex.EncodeToString(qsum[:]),
			Items:         len(items),
			Duplicate:     dup,
			Stale:         stale,
			AlreadyClosed: alreadyClosed,
			NotOnLedger:   notOnLedger,
			Clean:         len(dup) == 0 && len(stale) == 0 && len(alreadyClosed) == 0,
		}
		joinOrNone := func(s []string) string {
			if len(s) == 0 {
				return "none"
			}
			return strings.Join(s, ", ")
		}
		lines = append(lines,
			"## Queue Audit",
			"",
			fmt.Sprintf("- Queue: %s (%d items)", filepath.Base(queuePath), audit.Items),
			"- Duplicate job IDs: "+joinOrNone(dup),
			"- Stale items: "+joinOrNone(stale),
			"- Already closed on ledger but still open in queue: "+joinOrNone(alreadyClosed),
			"- Queue items not on ledger: "+joinOrNone(notOnLedger),
			"",
		)
	}

	content := strings.Join(lines, "\n")
	var outPtr *string
	if outPath != "" {
		absOut, _ := filepath.Abs(outPath)
		absLedger, _ := filepath.Abs(ledgerPath)
		absQueue := ""
		if queuePath != "" {
			absQueue, _ = filepath.Abs(queuePath)
		}
		if absOut == absLedger || (absQueue != "" && absOut == absQueue) {
			return nil, fmt.Errorf("refusing to write the index over the ledger or queue")
		}
		if err := os.WriteFile(outPath, []byte(content), 0o644); err != nil {
			return nil, err
		}
		o := outPath
		outPtr = &o
	}
	return &RulingsIndexResult{
		Rulings:      len(rulings),
		Active:       activeCount,
		LedgerSHA256: ledgerSHA,
		Index:        content,
		Out:          outPtr,
		QueueAudit:   audit,
	}, nil
}

func mapKeysSorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
