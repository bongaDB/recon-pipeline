// recon-pipeline orchestrates a subfinder -> httpx -> nuclei recon workflow.
//
// It does NOT reimplement those tools: it shells out to them, streams their
// output, and aggregates the results into a structured report (JSON + a
// human-readable summary). Standard library only.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

type config struct {
	domain         string
	outputDir      string
	severityFilter string // passed through to nuclei -severity (e.g. "high,critical")
	threads        int
	noColor        bool
}

// external tools we orchestrate.
var requiredTools = []string{"subfinder", "httpx", "nuclei"}

// ---------------------------------------------------------------------------
// Report data model
// ---------------------------------------------------------------------------

// liveHost is the subset of httpx JSON we care about.
type liveHost struct {
	URL        string `json:"url"`
	Input      string `json:"input"`
	StatusCode int    `json:"status_code"`
	Title      string `json:"title"`
	WebServer  string `json:"webserver"`
}

// finding is the subset of nuclei JSON we care about.
type finding struct {
	TemplateID string `json:"template-id"`
	Host       string `json:"host"`
	Severity   string `json:"severity"`
	Name       string `json:"name"`
}

type report struct {
	Domain        string         `json:"domain"`
	GeneratedAt   string         `json:"generated_at"`
	Subdomains    []string       `json:"subdomains"`
	LiveHosts     []liveHost     `json:"live_hosts"`
	Findings      []finding      `json:"findings"`
	SeverityCount map[string]int `json:"severity_count"`
	Stats         reportStats    `json:"stats"`
}

type reportStats struct {
	SubdomainCount int `json:"subdomain_count"`
	LiveHostCount  int `json:"live_host_count"`
	FindingCount   int `json:"finding_count"`
}

func main() {
	cfg := parseFlags()

	if cfg.domain == "" {
		fmt.Fprintln(os.Stderr, "error: a target domain is required (-d example.com)")
		flag.Usage()
		os.Exit(2)
	}

	// Preflight: fail early and clearly if a tool is missing.
	if err := preflight(); err != nil {
		fmt.Fprintf(os.Stderr, "\n%v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(cfg.outputDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "error: cannot create output dir %q: %v\n", cfg.outputDir, err)
		os.Exit(1)
	}

	rep := &report{
		Domain:        cfg.domain,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		SeverityCount: map[string]int{},
	}

	run(cfg, rep)
}

// writeJSON marshals v as indented JSON to path.
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.domain, "d", "", "target domain to enumerate (required)")
	flag.StringVar(&cfg.outputDir, "output-dir", "recon-output", "directory for report files")
	flag.StringVar(&cfg.severityFilter, "severity-filter", "", "nuclei severities to keep, comma-separated (e.g. high,critical)")
	flag.IntVar(&cfg.threads, "threads", 25, "concurrency passed to httpx and nuclei")
	flag.BoolVar(&cfg.noColor, "no-color", false, "disable ANSI colour in the summary")
	flag.Parse()
	return cfg
}
