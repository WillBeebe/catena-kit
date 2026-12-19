package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/catena-kit/vestigium"
)

const reportSchema = "agent-report/v1"

// AgentReport is the single-object JSON contract expected by Legatus.
type AgentReport struct {
	Schema  string `json:"schema"`
	Project string `json:"project"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
	Result  any    `json:"result"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "add":
		return runAdd(args[1:], stdout, stderr)
	case "revise":
		return runRevise(args[1:], stdout, stderr)
	case "provenance":
		return runProvenance(args[1:], stdout, stderr)
	case "stale":
		return runStale(args[1:], stdout, stderr)
	case "list":
		return runList(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "vestigium: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `vestigium - evidence-backed agent memory graph

Usage:
  vestigium <command> [flags]

Commands:
  demo         Run an offline demonstration emitting one agent-report/v1 JSON object
  add          Add a new evidence-backed claim to a graph JSON file
  revise       Revise or revalidate an existing claim and mark dependents stale
  provenance   Inspect a claim's upstream lineage and staleness at an explicit time
  stale        List stale claims and the sorted revalidation queue at an explicit time
  list         List all claims and their freshness status at an explicit time
  help         Show this help message

Run "vestigium <command> -h" for command-specific flags.`)
}

func runDemo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vestigium demo: unexpected arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}

	report, exitCode := executeDemo()
	if err := writeCompactJSON(stdout, report); err != nil {
		fmt.Fprintf(stderr, "vestigium demo: encode report: %v\n", err)
		return 1
	}
	return exitCode
}

type demoResult struct {
	EvaluatedAt            time.Time                    `json:"evaluated_at"`
	PersistedSchema        string                       `json:"persisted_schema"`
	PersistedBytes         int                          `json:"persisted_bytes"`
	ReopenedVerified       bool                         `json:"reopened_verified"`
	StaleBeforeRevision    int                          `json:"stale_before_revision"`
	UpstreamClaimID        string                       `json:"upstream_claim_id"`
	UpstreamPreviousSHA256 string                       `json:"upstream_previous_sha256"`
	UpstreamRevisedSHA256  string                       `json:"upstream_revised_sha256"`
	UpstreamRevision       uint64                       `json:"upstream_revision"`
	InvalidatedDependents  []string                     `json:"invalidated_dependents"`
	UnaffectedClaims       []string                     `json:"unaffected_claims"`
	RevalidationQueue      []vestigium.RevalidationItem `json:"revalidation_queue"`
	LeafProvenance         vestigium.ProvenanceReport   `json:"leaf_provenance"`
}

func executeDemo() (AgentReport, int) {
	fail := func(msg string, err error) (AgentReport, int) {
		return AgentReport{
			Schema:  reportSchema,
			Project: "vestigium",
			Status:  "error",
			Summary: fmt.Sprintf("%s: %v", msg, err),
			Result:  map[string]any{"error": err.Error()},
		}, 1
	}

	tmpDir, err := os.MkdirTemp("", "vestigium-demo-*")
	if err != nil {
		return fail("failed to create temporary directory", err)
	}
	defer os.RemoveAll(tmpDir)

	graphPath := filepath.Join(tmpDir, "memory.json")
	createdAt := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	revisedAt := createdAt.Add(30 * time.Minute)
	expiry := createdAt.Add(24 * time.Hour)

	specV1 := vestigium.DigestString("openapi-auth-spec:v1.0:bearer-jwt")
	specV2 := vestigium.DigestString("openapi-auth-spec:v1.1:mtls-required-admin")
	policyDigest := vestigium.DigestString("rbac-policy-matrix:derived-from-v1.0")
	deployDigest := vestigium.DigestString("release-gate-signoff:rbac-verified")
	budgetDigest := vestigium.DigestString("q4-compute-budget-ceiling:approved")

	g := vestigium.New()
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "src-api-spec",
		Statement:      "Admin API authentication specification requires bearer JWT tokens",
		EvidenceSHA256: specV1,
		Author:         "spec-agent",
		Confidence:     0.96,
		Expiry:         expiry,
	}, createdAt); err != nil {
		return fail("failed to add upstream claim", err)
	}
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "svc-auth-policy",
		Statement:      "Gateway RBAC policy aligns with admin API authentication spec",
		EvidenceSHA256: policyDigest,
		Author:         "policy-agent",
		Dependencies:   []string{"src-api-spec"},
		Confidence:     0.92,
		Expiry:         expiry,
	}, createdAt); err != nil {
		return fail("failed to add direct dependent claim", err)
	}
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "deploy-readiness",
		Statement:      "Production release checklist passes gateway RBAC policy verification",
		EvidenceSHA256: deployDigest,
		Author:         "release-agent",
		Dependencies:   []string{"svc-auth-policy"},
		Confidence:     0.90,
		Expiry:         expiry,
	}, createdAt); err != nil {
		return fail("failed to add transitive dependent claim", err)
	}
	if _, err := g.Add(vestigium.ClaimInput{
		ID:             "ops-budget-cap",
		Statement:      "Q4 compute budget ceiling remains within approved threshold",
		EvidenceSHA256: budgetDigest,
		Author:         "finance-agent",
		Confidence:     0.98,
		Expiry:         expiry,
	}, createdAt); err != nil {
		return fail("failed to add independent claim", err)
	}

	if err := vestigium.Save(graphPath, g); err != nil {
		return fail("failed to persist initial graph", err)
	}
	reopenedInitial, err := vestigium.Load(graphPath)
	if err != nil {
		return fail("failed to reopen initial graph", err)
	}
	queueBefore, err := reopenedInitial.RevalidationQueue(createdAt)
	if err != nil {
		return fail("failed to evaluate initial revalidation queue", err)
	}

	revisedStatement := "Admin API authentication specification now requires mTLS for admin endpoints"
	revRes, err := reopenedInitial.Revise(vestigium.ClaimRevision{
		ID:             "src-api-spec",
		Statement:      &revisedStatement,
		EvidenceSHA256: &specV2,
	}, revisedAt)
	if err != nil {
		return fail("failed to revise upstream claim", err)
	}

	if err := vestigium.Save(graphPath, reopenedInitial); err != nil {
		return fail("failed to persist revised graph", err)
	}
	rawBytes, err := os.ReadFile(graphPath)
	if err != nil {
		return fail("failed to inspect persisted file", err)
	}
	reopenedAfter, err := vestigium.Load(graphPath)
	if err != nil {
		return fail("failed to reopen revised graph", err)
	}

	queueAfter, err := reopenedAfter.RevalidationQueue(revisedAt)
	if err != nil {
		return fail("failed to build revalidation queue", err)
	}
	leafProv, err := reopenedAfter.Provenance("deploy-readiness", revisedAt)
	if err != nil {
		return fail("failed to inspect leaf provenance", err)
	}
	summaries, err := reopenedAfter.SummaryAt(revisedAt)
	if err != nil {
		return fail("failed to summarize claims", err)
	}

	unaffected := make([]string, 0)
	for _, s := range summaries {
		if !s.Stale && s.Claim.ID != "src-api-spec" {
			unaffected = append(unaffected, s.Claim.ID)
		}
	}

	reopenedVerified := len(queueBefore) == 0 &&
		len(queueAfter) == 2 &&
		queueAfter[0].ClaimID == "svc-auth-policy" &&
		queueAfter[1].ClaimID == "deploy-readiness" &&
		leafProv.Stale

	status := "ok"
	if !reopenedVerified {
		status = "attention"
	}

	return AgentReport{
		Schema:  reportSchema,
		Project: "vestigium",
		Status:  status,
		Summary: fmt.Sprintf(
			"Revising upstream claim %s to rev %d transitively invalidated %d dependents (%s) while leaving %d unrelated claim fresh after atomic persist and reopen.",
			revRes.Claim.ID,
			revRes.Claim.Revision,
			len(revRes.InvalidatedDependents),
			strings.Join(revRes.InvalidatedDependents, ", "),
			len(unaffected),
		),
		Result: demoResult{
			EvaluatedAt:            revisedAt,
			PersistedSchema:        vestigium.SchemaVersion,
			PersistedBytes:         len(rawBytes),
			ReopenedVerified:       reopenedVerified,
			StaleBeforeRevision:    len(queueBefore),
			UpstreamClaimID:        revRes.Claim.ID,
			UpstreamPreviousSHA256: revRes.PreviousEvidence,
			UpstreamRevisedSHA256:  revRes.Claim.EvidenceSHA256,
			UpstreamRevision:       revRes.Claim.Revision,
			InvalidatedDependents:  revRes.InvalidatedDependents,
			UnaffectedClaims:       unaffected,
			RevalidationQueue:      queueAfter,
			LeafProvenance:         leafProv,
		},
	}, 0
}

func runAdd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to vestigium JSON graph file (created if missing)")
	id := fs.String("id", "", "Unique claim identifier")
	statement := fs.String("statement", "", "Optional human-readable claim statement")
	sha256Hex := fs.String("sha256", "", "64-character hex SHA-256 evidence digest")
	evidenceFile := fs.String("evidence-file", "", "Local file whose SHA-256 digest backs this claim")
	author := fs.String("author", "", "Claim author identifier")
	depsCSV := fs.String("deps", "", "Comma-separated upstream claim IDs")
	confidence := fs.Float64("confidence", 0, "Confidence score in [0, 1]")
	expiryRaw := fs.String("expiry", "", "Expiry timestamp in RFC3339 format")
	atRaw := fs.String("at", "", "Explicit creation timestamp in RFC3339 format (defaults to current UTC time)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vestigium add: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	setFlags := visitedFlags(fs)

	if *filePath == "" || *id == "" || *author == "" || *expiryRaw == "" || !setFlags["confidence"] {
		fmt.Fprintln(stderr, "vestigium add: required flags are -file, -id, -author, -confidence, -expiry, and one of -sha256 or -evidence-file")
		return 2
	}
	digest, code := resolveDigest(*sha256Hex, *evidenceFile, true, stderr, "add")
	if code != 0 {
		return code
	}
	expiry, err := time.Parse(time.RFC3339, *expiryRaw)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium add: invalid -expiry %q (expected RFC3339): %v\n", *expiryRaw, err)
		return 2
	}
	now, err := parseOptionalAt(*atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium add: invalid -at %q (expected RFC3339): %v\n", *atRaw, err)
		return 2
	}

	var claim vestigium.Claim
	err = vestigium.Update(*filePath, func(g *vestigium.Graph) error {
		var addErr error
		claim, addErr = g.Add(vestigium.ClaimInput{
			ID:             *id,
			Statement:      *statement,
			EvidenceSHA256: digest,
			Author:         *author,
			Dependencies:   parseCSV(*depsCSV),
			Confidence:     *confidence,
			Expiry:         expiry,
		}, now)
		return addErr
	})
	if err != nil {
		fmt.Fprintf(stderr, "vestigium add: %v\n", err)
		return 1
	}
	if err := writeJSON(stdout, claim); err != nil {
		fmt.Fprintf(stderr, "vestigium add: write output: %v\n", err)
		return 1
	}
	return 0
}

func runRevise(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("revise", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to vestigium JSON graph file")
	id := fs.String("id", "", "Existing claim identifier to revise or revalidate")
	statement := fs.String("statement", "", "Updated claim statement")
	sha256Hex := fs.String("sha256", "", "Updated 64-character hex SHA-256 evidence digest")
	evidenceFile := fs.String("evidence-file", "", "Updated local evidence file to hash with SHA-256")
	author := fs.String("author", "", "Updated author identifier")
	depsCSV := fs.String("deps", "", "Replacement comma-separated upstream claim IDs")
	clearDeps := fs.Bool("clear-deps", false, "Clear all dependencies on the claim")
	confidence := fs.Float64("confidence", 0, "Updated confidence score in [0, 1]")
	expiryRaw := fs.String("expiry", "", "Updated expiry timestamp in RFC3339 format")
	atRaw := fs.String("at", "", "Explicit revision timestamp in RFC3339 format (defaults to current UTC time)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vestigium revise: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	setFlags := visitedFlags(fs)

	if *filePath == "" || *id == "" {
		fmt.Fprintln(stderr, "vestigium revise: required flags are -file and -id")
		return 2
	}
	if *clearDeps && setFlags["deps"] {
		fmt.Fprintln(stderr, "vestigium revise: cannot specify both -deps and -clear-deps")
		return 2
	}
	now, err := parseOptionalAt(*atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium revise: invalid -at %q (expected RFC3339): %v\n", *atRaw, err)
		return 2
	}

	rev := vestigium.ClaimRevision{ID: *id}
	if setFlags["statement"] {
		rev.Statement = statement
	}
	if setFlags["sha256"] || setFlags["evidence-file"] {
		digest, code := resolveDigest(*sha256Hex, *evidenceFile, false, stderr, "revise")
		if code != 0 {
			return code
		}
		rev.EvidenceSHA256 = &digest
	}
	if setFlags["author"] {
		rev.Author = author
	}
	if setFlags["confidence"] {
		rev.Confidence = confidence
	}
	if setFlags["expiry"] {
		expiry, err := time.Parse(time.RFC3339, *expiryRaw)
		if err != nil {
			fmt.Fprintf(stderr, "vestigium revise: invalid -expiry %q (expected RFC3339): %v\n", *expiryRaw, err)
			return 2
		}
		rev.Expiry = &expiry
	}
	if *clearDeps {
		empty := []string{}
		rev.Dependencies = &empty
	} else if setFlags["deps"] {
		deps := parseCSV(*depsCSV)
		rev.Dependencies = &deps
	}

	if _, err := os.Lstat(*filePath); err != nil {
		fmt.Fprintf(stderr, "vestigium revise: load graph: %v\n", err)
		return 1
	}

	var res vestigium.ReviseResult
	err = vestigium.Update(*filePath, func(g *vestigium.Graph) error {
		if _, err := os.Lstat(*filePath); err != nil {
			return fmt.Errorf("load graph: %w", err)
		}
		var revErr error
		res, revErr = g.Revise(rev, now)
		return revErr
	})
	if err != nil {
		fmt.Fprintf(stderr, "vestigium revise: %v\n", err)
		return 1
	}
	if err := writeJSON(stdout, res); err != nil {
		fmt.Fprintf(stderr, "vestigium revise: write output: %v\n", err)
		return 1
	}
	return 0
}

func runProvenance(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("provenance", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to vestigium JSON graph file")
	id := fs.String("id", "", "Claim identifier to inspect")
	atRaw := fs.String("at", "", "Explicit evaluation timestamp in RFC3339 format (defaults to current UTC time)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vestigium provenance: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if *filePath == "" || *id == "" {
		fmt.Fprintln(stderr, "vestigium provenance: required flags are -file and -id")
		return 2
	}
	now, err := parseOptionalAt(*atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium provenance: invalid -at %q (expected RFC3339): %v\n", *atRaw, err)
		return 2
	}

	g, err := vestigium.Load(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium provenance: load graph: %v\n", err)
		return 1
	}
	report, err := g.Provenance(*id, now)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium provenance: %v\n", err)
		return 1
	}
	if err := writeJSON(stdout, report); err != nil {
		fmt.Fprintf(stderr, "vestigium provenance: write output: %v\n", err)
		return 1
	}
	return 0
}

func runStale(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("stale", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to vestigium JSON graph file")
	atRaw := fs.String("at", "", "Explicit evaluation timestamp in RFC3339 format (defaults to current UTC time)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vestigium stale: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if *filePath == "" {
		fmt.Fprintln(stderr, "vestigium stale: required flag -file is missing")
		return 2
	}
	now, err := parseOptionalAt(*atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium stale: invalid -at %q (expected RFC3339): %v\n", *atRaw, err)
		return 2
	}

	g, err := vestigium.Load(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium stale: load graph: %v\n", err)
		return 1
	}
	queue, err := g.RevalidationQueue(now)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium stale: %v\n", err)
		return 1
	}

	out := struct {
		EvaluatedAt       time.Time                    `json:"evaluated_at"`
		TotalClaims       int                          `json:"total_claims"`
		StaleCount        int                          `json:"stale_count"`
		RevalidationQueue []vestigium.RevalidationItem `json:"revalidation_queue"`
	}{
		EvaluatedAt:       now,
		TotalClaims:       g.Len(),
		StaleCount:        len(queue),
		RevalidationQueue: queue,
	}
	if err := writeJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "vestigium stale: write output: %v\n", err)
		return 1
	}
	return 0
}

func runList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	filePath := fs.String("file", "", "Path to vestigium JSON graph file")
	atRaw := fs.String("at", "", "Explicit evaluation timestamp in RFC3339 format (defaults to current UTC time)")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vestigium list: unexpected positional arguments: %s\n", strings.Join(fs.Args(), " "))
		return 2
	}
	if *filePath == "" {
		fmt.Fprintln(stderr, "vestigium list: required flag -file is missing")
		return 2
	}
	now, err := parseOptionalAt(*atRaw)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium list: invalid -at %q (expected RFC3339): %v\n", *atRaw, err)
		return 2
	}

	g, err := vestigium.Load(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium list: load graph: %v\n", err)
		return 1
	}
	claims, err := g.SummaryAt(now)
	if err != nil {
		fmt.Fprintf(stderr, "vestigium list: %v\n", err)
		return 1
	}

	out := struct {
		Schema      string                  `json:"schema"`
		EvaluatedAt time.Time               `json:"evaluated_at"`
		Count       int                     `json:"count"`
		Claims      []vestigium.ClaimStatus `json:"claims"`
	}{
		Schema:      vestigium.SchemaVersion,
		EvaluatedAt: now,
		Count:       len(claims),
		Claims:      claims,
	}
	if err := writeJSON(stdout, out); err != nil {
		fmt.Fprintf(stderr, "vestigium list: write output: %v\n", err)
		return 1
	}
	return 0
}

func visitedFlags(fs *flag.FlagSet) map[string]bool {
	m := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		m[f.Name] = true
	})
	return m
}

func resolveDigest(sha256Hex, evidenceFile string, required bool, stderr io.Writer, cmd string) (string, int) {
	if sha256Hex != "" && evidenceFile != "" {
		fmt.Fprintf(stderr, "vestigium %s: specify only one of -sha256 or -evidence-file\n", cmd)
		return "", 2
	}
	if evidenceFile != "" {
		digest, err := vestigium.DigestFile(evidenceFile)
		if err != nil {
			fmt.Fprintf(stderr, "vestigium %s: hash evidence file: %v\n", cmd, err)
			return "", 1
		}
		return digest, 0
	}
	if sha256Hex == "" {
		if required {
			fmt.Fprintf(stderr, "vestigium %s: must provide either -sha256 or -evidence-file\n", cmd)
			return "", 2
		}
		return "", 0
	}
	return sha256Hex, 0
}

func parseOptionalAt(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Now().UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

func writeCompactJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
