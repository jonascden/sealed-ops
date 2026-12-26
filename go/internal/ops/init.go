package ops

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	Version          = "0.3.0"
	ReviewOnlyHeader = "REVIEW_ONLY / DERIVED_NOT_ACCEPTED"
)

// InitResult is returned by InitPacket.
type InitResult struct {
	Packet  string   `json:"packet"`
	JobID   string   `json:"job_id"`
	Created []string `json:"created"`
}

// InitPacket scaffolds CLAIM, PREREG.md, METRICS.json, and RESULT.md.
func InitPacket(packetDir, jobID, writer, reviewer string, force bool) (*InitResult, error) {
	if writer == "" {
		writer = "worker-role"
	}
	if reviewer == "" {
		reviewer = "independent-auditor"
	}
	if jobID == "" {
		jobID = filepath.Base(filepath.Clean(packetDir))
		if jobID == "." || jobID == string(filepath.Separator) || jobID == "" {
			jobID = "JOB-001"
		}
	}
	order := []string{"CLAIM", "PREREG.md", "METRICS.json", "RESULT.md"}
	fence := "\x60\x60\x60"
	templates := map[string]string{
		"CLAIM": fmt.Sprintf("%s\n\n# CLAIM: %s\n\n- Writer: %s\n- Claim: <one sentence stating what this packet claims to have achieved>\n",
			ReviewOnlyHeader, jobID, writer),
		"PREREG.md": fmt.Sprintf("# PREREG: %s\n\nWritten before the run. Do not edit gates after results exist; write a new versioned packet instead.\n\n- Writer: %s\n- Reviewer: %s (must differ from writer)\n- Promotion: human approval only\n\n%sjson-gates\n{\n  \"gates\": [\n    {\"id\": \"G1-row-conservation\", \"metric\": \"row_count_delta\", \"op\": \"==\", \"limit\": 0},\n    {\"id\": \"G2-rejected-rows\", \"metric\": \"rejected_rows\", \"op\": \"<=\", \"limit\": 0}\n  ]\n}\n%s\n",
			jobID, writer, reviewer, fence, fence),
		"METRICS.json": "{\n  \"schema\": \"sealed-ops.metrics/v1\",\n  \"rows_in\": 0,\n  \"rows_out\": 0,\n  \"row_count_delta\": 0,\n  \"rejected_rows\": 0\n}\n",
		"RESULT.md": fmt.Sprintf("%s\n\n# Result: %s\n\nReport raw values matching METRICS.json. Do not round values to a gate boundary.\n\nCandidate output only. Release requires independent review and human approval.\n",
			ReviewOnlyHeader, jobID),
	}

	if !force {
		var existing []string
		for _, name := range order {
			if _, err := os.Stat(filepath.Join(packetDir, name)); err == nil {
				existing = append(existing, name)
			}
		}
		if len(existing) > 0 {
			return nil, fmt.Errorf("refusing to overwrite existing file(s): %s (pass --force to overwrite)", strings.Join(existing, ", "))
		}
	}
	if err := os.MkdirAll(packetDir, 0o755); err != nil {
		return nil, err
	}
	for _, name := range order {
		if err := os.WriteFile(filepath.Join(packetDir, name), []byte(templates[name]), 0o644); err != nil {
			return nil, err
		}
	}
	return &InitResult{Packet: packetDir, JobID: jobID, Created: order}, nil
}
