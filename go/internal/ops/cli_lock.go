package ops

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	ExitUsageCap    = 75
	ExitCooldown    = 76
	ExitLoad        = 77
	ExitLockTimeout = 78
)

var apiKeyVars = map[string]bool{
	"OPENAI_API_KEY":    true,
	"ANTHROPIC_API_KEY": true,
	"GEMINI_API_KEY":    true,
	"GOOGLE_API_KEY":    true,
	"XAI_API_KEY":       true,
	"GROK_API_KEY":      true,
	"MISTRAL_API_KEY":   true,
	"COHERE_API_KEY":    true,
}

var providerRe = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]*$")

func isoUTC(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000Z")
}

func round3(v float64) float64 {
	return math.Round(v*1000) / 1000
}

type providerState struct {
	LastCallEpoch float64 `json:"last_call_epoch"`
	LastCallUTC   string  `json:"last_call_utc"`
	LastExitCode  int     `json:"last_exit_code"`
}

type cooldownState struct {
	Providers map[string]providerState `json:"providers"`
}

func readCooldownState(path string) cooldownState {
	st := cooldownState{Providers: map[string]providerState{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	if err := json.Unmarshal(raw, &st); err != nil || st.Providers == nil {
		return cooldownState{Providers: map[string]providerState{}}
	}
	return st
}

func writeCooldownState(path string, st cooldownState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func appendLockLog(logPath string, rec map[string]any) error {
	if err := os.MkdirAll(filepath.Dir(filepath.Clean(logPath)), 0o755); err != nil {
		return err
	}
	lk, err := AcquireFileLock(logPath+".lock", -1)
	if err != nil {
		return err
	}
	defer lk.Release()
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// CLILockOptions configures RunLocked.
type CLILockOptions struct {
	Command      []string
	Provider     string
	LockDir      string
	LogPath      string
	CooldownMin  float64
	UsagePct     *float64
	MaxUsagePct  float64
	MaxLoad      *float64
	StripAPIKeys bool
	LockTimeout  *float64
}

// CLILockSummary is the structured summary emitted by cli-lock.
type CLILockSummary struct {
	Status      string   `json:"status"`
	Provider    string   `json:"provider"`
	WaitSeconds *float64 `json:"wait_seconds"`
	HoldSeconds *float64 `json:"hold_seconds"`
	Reason      *string  `json:"reason"`
	ExitCode    int      `json:"exit_code"`
	StrippedEnv []string `json:"stripped_env"`
	Warnings    []string `json:"warnings"`
}

// RunLocked executes opts.Command under a single-host mutex with pacing guardrails.
func RunLocked(opts CLILockOptions) (*CLILockSummary, error) {
	if len(opts.Command) == 0 {
		return nil, fmt.Errorf("no command given")
	}
	provider := opts.Provider
	if provider == "" {
		provider = "default"
	}
	if !providerRe.MatchString(provider) {
		return nil, fmt.Errorf("invalid provider name: %q", provider)
	}
	lockDir := opts.LockDir
	if lockDir == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		lockDir = filepath.Join(cwd, ".sealed-ops-locks")
	}
	if err := os.MkdirAll(lockDir, 0o755); err != nil {
		return nil, err
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = filepath.Join(lockDir, "cli-lock-runs.jsonl")
	}
	statePath := filepath.Join(lockDir, "cooldown-state.json")
	stateLockPath := filepath.Join(lockDir, "cooldown-state.lock")

	loadVal, hasLoad := Load1()
	var loadBefore any = nil
	if hasLoad {
		loadBefore = loadVal
	}
	warnings := []string{}
	if opts.MaxLoad != nil && !hasLoad {
		msg := "WARNING: --max-load was specified, but 1-minute load average is unavailable on this platform; load gate skipped"
		warnings = append(warnings, msg)
		fmt.Fprintln(os.Stderr, msg)
	}

	rec := map[string]any{
		"provider":      provider,
		"pid":           os.Getpid(),
		"command":       opts.Command,
		"requested_at":  isoUTC(time.Now()),
		"load1_before":  loadBefore,
		"cooldown_min":  opts.CooldownMin,
		"usage_pct":     opts.UsagePct,
		"max_usage_pct": opts.MaxUsagePct,
		"max_load":      opts.MaxLoad,
		"stripped_env":  []string{},
		"warnings":      warnings,
	}

	refuse := func(reason string, code int, waitSec *float64) *CLILockSummary {
		rec["status"] = "REFUSED"
		rec["reason"] = reason
		rec["exit_code"] = code
		rec["finished_at"] = isoUTC(time.Now())
		_ = appendLockLog(logPath, rec)
		r := reason
		return &CLILockSummary{
			Status:      "REFUSED",
			Provider:    provider,
			WaitSeconds: waitSec,
			Reason:      &r,
			ExitCode:    code,
			StrippedEnv: []string{},
			Warnings:    warnings,
		}
	}

	if opts.UsagePct != nil && *opts.UsagePct >= opts.MaxUsagePct {
		return refuse(fmt.Sprintf("usage %v%% >= cap %v%%", *opts.UsagePct, opts.MaxUsagePct), ExitUsageCap, nil), nil
	}
	if opts.MaxLoad != nil && hasLoad && loadVal > *opts.MaxLoad {
		return refuse(fmt.Sprintf("host load1 %v > max %v", loadVal, *opts.MaxLoad), ExitLoad, nil), nil
	}

	lockPath := filepath.Join(lockDir, provider+".lock")
	timeout := -1.0
	if opts.LockTimeout != nil {
		timeout = *opts.LockTimeout
	}
	waitStart := time.Now()
	lk, err := AcquireFileLock(lockPath, timeout)
	if err != nil {
		if errors.Is(err, ErrLockTimeout) {
			ws := round3(time.Since(waitStart).Seconds())
			rec["wait_seconds"] = ws
			return refuse("lock timeout", ExitLockTimeout, &ws), nil
		}
		return nil, err
	}
	defer lk.Release()

	acquired := time.Now()
	waitSec := round3(acquired.Sub(waitStart).Seconds())
	rec["acquired_at"] = isoUTC(acquired)
	rec["wait_seconds"] = waitSec

	if opts.CooldownMin > 0 {
		slk, err := AcquireFileLock(stateLockPath, -1)
		if err != nil {
			return nil, err
		}
		st := readCooldownState(statePath)
		slk.Release()
		if prev, ok := st.Providers[provider]; ok && prev.LastCallEpoch > 0 {
			elapsedMin := (float64(time.Now().UnixNano())/1e9 - prev.LastCallEpoch) / 60.0
			rec["cooldown_elapsed_min"] = round3(elapsedMin)
			if elapsedMin < opts.CooldownMin {
				rem := opts.CooldownMin - elapsedMin
				rec["cooldown_remaining_min"] = round3(rem)
				return refuse(fmt.Sprintf("cooldown active for %s: %.2f min remaining", provider, rem), ExitCooldown, &waitSec), nil
			}
		}
	}

	childEnv := os.Environ()
	stripped := []string{}
	if opts.StripAPIKeys {
		filtered := make([]string, 0, len(childEnv))
		for _, kv := range childEnv {
			k := kv
			if idx := strings.IndexByte(kv, '='); idx >= 0 {
				k = kv[:idx]
			}
			if apiKeyVars[k] {
				stripped = append(stripped, k)
				continue
			}
			filtered = append(filtered, kv)
		}
		sort.Strings(stripped)
		childEnv = filtered
	}
	rec["stripped_env"] = stripped

	started := time.Now()
	rec["started_at"] = isoUTC(started)
	cmd := exec.Command(opts.Command[0], opts.Command[1:]...)
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	runErr := cmd.Run()
	code := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			code = exitErr.ExitCode()
		} else if errors.Is(runErr, exec.ErrNotFound) || errors.Is(runErr, os.ErrNotExist) {
			code = 127
		} else if errors.Is(runErr, os.ErrPermission) {
			code = 126
		} else {
			code = 1
		}
	}
	released := time.Now()
	holdSec := round3(released.Sub(acquired).Seconds())

	if slk, err := AcquireFileLock(stateLockPath, -1); err == nil {
		st := readCooldownState(statePath)
		st.Providers[provider] = providerState{
			LastCallEpoch: float64(released.UnixNano()) / 1e9,
			LastCallUTC:   isoUTC(released),
			LastExitCode:  code,
		}
		_ = writeCooldownState(statePath, st)
		slk.Release()
	}

	var loadAfter any = nil
	if la, ok := Load1(); ok {
		loadAfter = la
	}
	rec["status"] = "RAN"
	rec["released_at"] = isoUTC(released)
	rec["hold_seconds"] = holdSec
	rec["load1_after"] = loadAfter
	rec["exit_code"] = code
	rec["state_file"] = statePath
	_ = appendLockLog(logPath, rec)

	return &CLILockSummary{
		Status:      "RAN",
		Provider:    provider,
		WaitSeconds: &waitSec,
		HoldSeconds: &holdSec,
		Reason:      nil,
		ExitCode:    code,
		StrippedEnv: stripped,
		Warnings:    warnings,
	}, nil
}
