package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jonascden/sealed-ops/go/internal/ops"
)

type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type optFloat struct {
	set bool
	val float64
}

func (f *optFloat) String() string {
	if !f.set {
		return ""
	}
	return strconv.FormatFloat(f.val, 'f', -1, 64)
}

func (f *optFloat) Set(v string) error {
	p, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return err
	}
	f.val = p
	f.set = true
	return nil
}

func (f *optFloat) ptr() *float64 {
	if !f.set {
		return nil
	}
	v := f.val
	return &v
}

func reorderFlags(fs *flag.FlagSet, args []string) []string {
	isBool := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			isBool[f.Name] = true
		}
	})
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if !isBool[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func printJSON(v any) {
	data, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(data))
}

func emitError(kind, msg string, asJSON bool) {
	if asJSON {
		data, _ := json.Marshal(map[string]any{"ok": false, "error": kind, "message": msg})
		fmt.Println(string(data))
	} else {
		fmt.Fprintf(os.Stderr, "%s: %s\n", kind, msg)
	}
}

func usage() {
	fmt.Println("usage: sealed-ops [--version] <command> [args]")
	fmt.Println()
	fmt.Println("commands:")
	fmt.Println("  init           scaffold a new packet from clean templates")
	fmt.Println("  prereg         hash PREREG.md (and optional gates.json) and log a PREREG commitment row")
	fmt.Println("  seal           write an LF-only SHA256SUMS manifest for a packet")
	fmt.Println("  verify         strictly read-only packet verification (verdict, hashes, optional SSH signer)")
	fmt.Println("  defend-check   verify Attack/Defend hash bindings, identities, dispositions, and evidence")
	fmt.Println("  attest         generate an in-toto Statement v1 attestation (optionally SSH-signed)")
	fmt.Println("  review-gate    independent, artifact-grounded review")
	fmt.Println("  ledger-append  append one hash-chained row to the locked append-only ledger")
	fmt.Println("  ledger-verify  strictly read-only integrity and hash-chain check of a ledger")
	fmt.Println("  rulings-index  read-only rulings extract and queue audit")
	fmt.Println("  cli-lock       [optional add-on] run a command under a single-host mutex")
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		usage()
		return 0
	}
	if args[0] == "--version" || args[0] == "-V" {
		fmt.Printf("sealed-ops %s\n", ops.Version)
		return 0
	}
	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "init":
		fs := flag.NewFlagSet("init", flag.ContinueOnError)
		jobID := fs.String("job-id", "", "job identifier")
		writer := fs.String("writer", "worker-role", "writer role")
		reviewer := fs.String("reviewer", "independent-auditor", "reviewer role")
		force := fs.Bool("force", false, "overwrite existing files")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			emitError("ERROR", "init requires <packet-dir>", *asJSON)
			return 2
		}
		res, err := ops.InitPacket(fs.Arg(0), *jobID, *writer, *reviewer, *force)
		if err != nil {
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(res)
		} else {
			fmt.Printf("initialized %s (%s)\n", res.Packet, strings.Join(res.Created, ", "))
		}
		return 0

	case "prereg":
		fs := flag.NewFlagSet("prereg", flag.ContinueOnError)
		ledgerPath := fs.String("ledger", "", "path to LANE-LEDGER.md")
		jobID := fs.String("job-id", "", "job identifier")
		owner := fs.String("owner", "", "owner role")
		gatesPath := fs.String("gates", "", "optional gates.json path")
		notes := fs.String("notes", "-", "optional extra notes")
		ts := fs.String("timestamp", "", "UTC ISO-8601 ending in Z")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 || *ledgerPath == "" || *jobID == "" || *owner == "" {
			emitError("ERROR", "prereg requires <prereg.md> --ledger --job-id --owner", *asJSON)
			return 2
		}
		res, err := ops.PreregCommit(fs.Arg(0), *ledgerPath, *jobID, *owner, *gatesPath, *notes, *ts)
		if err != nil {
			var ref *ops.LedgerRefusalError
			if errors.As(err, &ref) {
				emitError("REFUSED", ref.Error(), *asJSON)
				return 3
			}
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(res)
		} else {
			fmt.Printf("prereg committed %s (line %d)\n", res.JobID, res.Line)
			fmt.Printf("prereg sha256 %s\n", res.PreregSHA256)
			if res.GatesSHA256 != nil {
				fmt.Printf("gates sha256 %s\n", *res.GatesSHA256)
			}
			fmt.Printf("row sha256 %s\n", res.RowSHA256)
		}
		return 0

	case "seal":
		fs := flag.NewFlagSet("seal", flag.ContinueOnError)
		algo := fs.String("algo", "sha256", "hash algorithm (sha256; md5 is deprecated/legacy-only)")
		normLF := fs.Bool("normalize-lf", false, "convert CRLF/CR to LF in text files before sealing")
		force := fs.Bool("force", false, "overwrite existing manifest")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			emitError("ERROR", "seal requires <packet-dir>", *asJSON)
			return 2
		}
		res, err := ops.SealPacket(fs.Arg(0), *algo, *normLF, *force)
		if err != nil {
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(res)
		} else {
			fmt.Printf("sealed %d files (%s); manifest %s %s\n", res.Files, res.Manifest, res.Algo, res.ManifestHash)
		}
		return 0

	case "verify":
		fs := flag.NewFlagSet("verify", flag.ContinueOnError)
		algo := fs.String("algo", "sha256", "hash algorithm (sha256; md5 is deprecated/legacy-only)")
		reqRO := fs.Bool("require-review-only", false, "require REVIEW_ONLY header")
		reqVerdict := fs.String("require-verdict", "", "require REVIEW.md VERDICT and verify recorded hashes")
		reqSigner := fs.String("require-signer", "", "require valid OpenSSH attestation signature from identity")
		allowedSigners := fs.String("allowed-signers", "", "path to OpenSSH allowed_signers file")
		attPath := fs.String("attestation", "", "path to ATTESTATION.json")
		reqDefend := fs.Bool("require-defend", false, "require passing defend-check on packet")
		pinned := fs.String("pinned-inputs", "", "JSON string or path to pinned inputs")
		var maxExt stringSlice
		fs.Var(&maxExt, "max-ext", "extension cap .EXT=N")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			emitError("ERROR", "verify requires <packet-dir>", *asJSON)
			return 2
		}
		rep, err := ops.VerifyPacketWithOptions(fs.Arg(0), ops.VerifyOptions{
			Algo:              *algo,
			RequireReviewOnly: *reqRO,
			RequireVerdict:    *reqVerdict,
			RequireSigner:     *reqSigner,
			AllowedSigners:    *allowedSigners,
			AttestationPath:   *attPath,
			RequireDefend:     *reqDefend,
			PinnedInputs:      *pinned,
			MaxExt:            maxExt,
		})
		if err != nil {
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(rep)
		} else {
			fmt.Printf("packet: %s\n", rep.Packet)
			fmt.Printf("algo: %s (%s)\n", rep.Algo, rep.Manifest)
			fmt.Printf("checksums: %s\n", rep.Checksums)
			fmt.Printf("unlisted files: %d\n", len(rep.Unlisted))
			fmt.Printf("missing files: %d\n", len(rep.Missing))
			fmt.Printf("stray artifacts: %d\n", len(rep.Stray))
			fmt.Printf("CR bytes: %d\n", rep.CRBytes)
			if rep.ReviewBinding != nil {
				fmt.Printf("review verdict: %s (required: %s)\n", rep.ReviewBinding.ActualVerdict, rep.ReviewBinding.ExpectedVerdict)
			}
			if rep.Attestation != nil {
				sigLabel := "FAIL"
				if rep.Attestation.SignatureOK {
					sigLabel = "OK"
				}
				fmt.Printf("attestation: signer=%s sig=%s subjects=%d\n", rep.Attestation.Signer, sigLabel, rep.Attestation.SubjectsVerified)
			}
			if rep.DefendBinding != nil {
				fmt.Printf("defend verdict: %s (ok: %v)\n", rep.DefendBinding.Verdict, rep.DefendBinding.OK)
			}
			for _, p := range rep.PinnedInputs {
				fmt.Printf("pinned input %s: %s\n", p.Status, p.Path)
			}
			for _, prob := range rep.Problems {
				fmt.Printf("PROBLEM: %s\n", prob)
			}
			if rep.OK {
				fmt.Println("VERIFY: PASS")
			} else {
				fmt.Println("VERIFY: FAIL")
			}
		}
		if rep.OK {
			return 0
		}
		return 1

	case "defend-check":
		fs := flag.NewFlagSet("defend-check", flag.ContinueOnError)
		attackPath := fs.String("attack", "", "path to ATTACK.md or ATTACK.json (default: <packet>/ATTACK.md)")
		defendPath := fs.String("defend", "", "path to DEFEND.md or DEFEND.json (default: <packet>/DEFEND.md)")
		worker := fs.String("worker", "", "optional worker identity override")
		failOn := fs.String("fail-on", "high", "minimum severity requiring disposition (critical, high, medium, low)")
		strict := fs.Bool("strict", false, "alias for --fail-on low (require all severities)")
		allowCritAR := fs.Bool("allow-critical-accepted-risk", false, "allow accepted-risk on critical findings with residual_risk and approval")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			emitError("ERROR", "defend-check requires <packet-dir>", *asJSON)
			return 2
		}
		hasWorker := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "worker" {
				hasWorker = true
			}
		})
		rep, err := ops.CheckDefend(ops.DefendOptions{
			PacketDir:                 fs.Arg(0),
			AttackPath:                *attackPath,
			DefendPath:                *defendPath,
			WorkerOverride:            *worker,
			HasWorkerOverride:         hasWorker,
			FailOn:                    *failOn,
			Strict:                    *strict,
			AllowCriticalAcceptedRisk: *allowCritAR,
		})
		if err != nil {
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(rep)
		} else {
			fmt.Printf("verdict: %s\n", rep.Verdict)
			fmt.Printf("identities: worker=%s attacker=%s defender=%s (distinct: %v)\n",
				rep.Identities.Worker, rep.Identities.Attacker, rep.Identities.Defender, rep.Identities.Distinct)
			fmt.Printf("findings: total=%d blocking=%d dispositioned=%d\n",
				rep.Findings.Total, rep.Findings.Blocking, rep.Findings.Dispositioned)
			for _, prob := range rep.Problems {
				fmt.Printf("PROBLEM: %s\n", prob)
			}
			if rep.OK {
				fmt.Println("DEFEND-CHECK: PASS")
			} else {
				fmt.Println("DEFEND-CHECK: FAIL")
			}
		}
		if rep.OK {
			return 0
		}
		return 1

	case "attest":
		fs := flag.NewFlagSet("attest", flag.ContinueOnError)
		out := fs.String("out", "", "output path (default: <packet>/ATTESTATION.json)")
		writer := fs.String("writer", "", "writer role (default: parsed from REVIEW.md)")
		reviewer := fs.String("reviewer", "", "reviewer role (default: parsed from REVIEW.md)")
		verdict := fs.String("verdict", "", "review verdict (default: parsed from REVIEW.md)")
		ledgerHead := fs.String("ledger-head", "", "optional 64-hex ledger head SHA-256")
		signKey := fs.String("sign-key", "", "optional OpenSSH private key path")
		ts := fs.String("timestamp", "", "UTC ISO-8601 ending in Z")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			emitError("ERROR", "attest requires <packet-dir>", *asJSON)
			return 2
		}
		res, err := ops.CreateAttestation(ops.AttestOptions{
			PacketDir:  fs.Arg(0),
			OutPath:    *out,
			Writer:     *writer,
			Reviewer:   *reviewer,
			Verdict:    *verdict,
			LedgerHead: *ledgerHead,
			SignKey:    *signKey,
			Timestamp:  *ts,
		})
		if err != nil {
			var ae *ops.AttestationError
			if errors.As(err, &ae) {
				emitError("REFUSED", ae.Error(), *asJSON)
				return 5
			}
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(res)
		} else {
			sigNote := " (unsigned)"
			if res.Signed && res.Signature != nil {
				sigNote = fmt.Sprintf(" (signed: %s)", *res.Signature)
			}
			fmt.Printf("attested %s (%d subjects)%s\n", res.Attestation, res.Subjects, sigNote)
			fmt.Printf("attestation sha256 %s\n", res.AttestationSHA256)
		}
		return 0

	case "ledger-append":
		fs := flag.NewFlagSet("ledger-append", flag.ContinueOnError)
		jobID := fs.String("job-id", "", "job id")
		owner := fs.String("owner", "", "owner")
		status := fs.String("status", "", "status")
		notes := fs.String("notes", "-", "notes")
		ts := fs.String("timestamp", "", "UTC ISO-8601 ending in Z")
		var reqLogged, forbid stringSlice
		fs.Var(&reqLogged, "requires-logged", "required prior JOB_ID")
		fs.Var(&forbid, "forbid", "extra forbidden regex")
		forbidIPs := fs.Bool("forbid-ips", false, "forbid all non-version IPv4 addresses")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 || *jobID == "" || *owner == "" || *status == "" {
			emitError("ERROR", "ledger-append requires <ledger> --job-id --owner --status", *asJSON)
			return 2
		}
		res, err := ops.AppendRow(fs.Arg(0), *jobID, *owner, *status, *notes, *ts, reqLogged, forbid, *forbidIPs)
		if err != nil {
			var ref *ops.LedgerRefusalError
			if errors.As(err, &ref) {
				emitError("REFUSED", ref.Error(), *asJSON)
				return 3
			}
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(res)
		} else {
			fmt.Printf("appended line %d\n", res.Line)
			fmt.Printf("prev sha256 %s\n", res.PrevSHA256)
			fmt.Printf("row sha256 %s\n", res.RowSHA256)
			fmt.Printf("ledger sha256 %s\n", res.LedgerSHA256)
		}
		return 0

	case "ledger-verify":
		fs := flag.NewFlagSet("ledger-verify", flag.ContinueOnError)
		expectedHead := fs.String("expected-head", "", "optional expected 64-hex head ROW_SHA256")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			emitError("ERROR", "ledger-verify requires <ledger>", *asJSON)
			return 2
		}
		rep := ops.VerifyLedgerWithHead(fs.Arg(0), *expectedHead)
		if *asJSON {
			printJSON(rep)
		} else {
			fmt.Printf("ledger: %s\n", rep.Ledger)
			fmt.Printf("rows: %d\n", rep.Rows)
			if rep.HeadSHA256 != nil {
				fmt.Printf("head sha256: %s\n", *rep.HeadSHA256)
			}
			if rep.LedgerSHA256 != nil {
				fmt.Printf("ledger sha256: %s\n", *rep.LedgerSHA256)
			}
			for _, prob := range rep.Problems {
				fmt.Printf("PROBLEM: %s\n", prob)
			}
			if rep.OK {
				fmt.Println("LEDGER VERIFY: PASS")
			} else {
				fmt.Println("LEDGER VERIFY: FAIL")
			}
		}
		if rep.OK {
			return 0
		}
		return 1

	case "rulings-index":
		fs := flag.NewFlagSet("rulings-index", flag.ContinueOnError)
		out := fs.String("out", "", "output file")
		queue := fs.String("queue", "", "optional queue.json")
		staleDays := fs.Float64("stale-days", 7.0, "stale threshold in days")
		failFindings := fs.Bool("fail-on-findings", false, "exit 1 if queue audit has findings")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			emitError("ERROR", "rulings-index requires <ledger>", *asJSON)
			return 2
		}
		res, err := ops.BuildRulingsIndex(fs.Arg(0), *out, *queue, *staleDays, time.Time{})
		if err != nil {
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(res)
		} else {
			if *out == "" {
				fmt.Print(res.Index)
			} else {
				fmt.Printf("wrote %s (%d rulings, %d active)\n", *out, res.Rulings, res.Active)
			}
			if res.QueueAudit != nil {
				fmt.Printf("queue audit: duplicates=%d stale=%d already_closed=%d\n",
					len(res.QueueAudit.Duplicate), len(res.QueueAudit.Stale), len(res.QueueAudit.AlreadyClosed))
			}
		}
		if res.QueueAudit != nil && *failFindings && !res.QueueAudit.Clean {
			return 1
		}
		return 0

	case "review-gate":
		fs := flag.NewFlagSet("review-gate", flag.ContinueOnError)
		metrics := fs.String("metrics", "", "METRICS.json path")
		gates := fs.String("gates", "", "gates.json or PREREG.md path")
		prereg := fs.String("prereg", "", "optional PREREG.md path")
		writer := fs.String("writer", "", "writer name")
		reviewer := fs.String("reviewer", "", "reviewer name")
		wVerdict := fs.String("writer-verdict", "", "writer verdict")
		rVerdict := fs.String("reviewer-verdict", "", "reviewer verdict")
		tiebreaker := fs.String("tiebreaker", "", "third-party tiebreaker")
		tbVerdict := fs.String("tiebreaker-verdict", "", "tiebreaker verdict")
		resultProse := fs.String("result", "", "optional RESULT.md")
		out := fs.String("out", "", "output REVIEW.md")
		force := fs.Bool("force", false, "overwrite existing REVIEW.md")
		asJSON := fs.Bool("json", false, "print JSON")
		if err := fs.Parse(reorderFlags(fs, rest)); err != nil {
			return 2
		}
		if *metrics == "" || *gates == "" || *writer == "" || *reviewer == "" {
			emitError("ERROR", "review-gate requires --metrics --gates --writer --reviewer", *asJSON)
			return 2
		}
		res, err := ops.RunReviewGate(ops.ReviewGateOptions{
			MetricsPath:       *metrics,
			GatesPath:         *gates,
			Writer:            *writer,
			Reviewer:          *reviewer,
			WriterVerdict:     *wVerdict,
			ReviewerVerdict:   *rVerdict,
			Tiebreaker:        *tiebreaker,
			TiebreakerVerdict: *tbVerdict,
			ResultProse:       *resultProse,
			PreregPath:        *prereg,
			OutPath:           *out,
			Force:             *force,
		})
		if err != nil {
			var rge *ops.ReviewGateError
			if errors.As(err, &rge) {
				emitError("REFUSED", rge.Error(), *asJSON)
				return 4
			}
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(res)
		} else {
			if *out == "" {
				fmt.Print(res.ReviewMD)
			} else {
				fmt.Printf("wrote %s\n", *out)
			}
			fmt.Printf("VERDICT: %s\n", res.Verdict)
		}
		if res.Verdict == "FAIL" {
			return 1
		}
		return 0

	case "cli-lock":
		fs := flag.NewFlagSet("cli-lock", flag.ContinueOnError)
		provider := fs.String("provider", "default", "provider name")
		lockDir := fs.String("lock-dir", "", "lock directory")
		logPath := fs.String("log", "", "JSONL run log path")
		cooldownMin := fs.Float64("cooldown-min", 0.0, "cooldown minutes")
		var usagePct, maxLoad, lockTimeout optFloat
		fs.Var(&usagePct, "usage-pct", "current usage percent")
		maxUsagePct := fs.Float64("max-usage-pct", 80.0, "usage cap percent")
		fs.Var(&maxLoad, "max-load", "max 1-min host load")
		stripKeys := fs.Bool("strip-api-keys", false, "strip pay-per-token API key env vars")
		fs.Var(&lockTimeout, "lock-timeout", "lock timeout in seconds")
		asJSON := fs.Bool("json", false, "print JSON summary")

		flagPart := rest
		var cmdPart []string
		for i, a := range rest {
			if a == "--" {
				flagPart = rest[:i]
				cmdPart = rest[i+1:]
				break
			}
		}
		if err := fs.Parse(flagPart); err != nil {
			return 2
		}
		if len(cmdPart) == 0 {
			cmdPart = fs.Args()
		}
		if len(cmdPart) == 0 {
			emitError("ERROR", "cli-lock: no command given (use -- command ...)", *asJSON)
			return 2
		}
		sum, err := ops.RunLocked(ops.CLILockOptions{
			Command:      cmdPart,
			Provider:     *provider,
			LockDir:      *lockDir,
			LogPath:      *logPath,
			CooldownMin:  *cooldownMin,
			UsagePct:     usagePct.ptr(),
			MaxUsagePct:  *maxUsagePct,
			MaxLoad:      maxLoad.ptr(),
			StripAPIKeys: *stripKeys,
			LockTimeout:  lockTimeout.ptr(),
		})
		if err != nil {
			emitError("ERROR", err.Error(), *asJSON)
			return 2
		}
		if *asJSON {
			printJSON(sum)
		} else {
			data, _ := json.Marshal(sum)
			fmt.Println(string(data))
		}
		return sum.ExitCode

	default:
		emitError("ERROR", fmt.Sprintf("unknown command %q", cmd), false)
		usage()
		return 2
	}
}
