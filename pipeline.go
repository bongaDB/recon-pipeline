package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// install hints shown when a tool is missing from PATH.
var installHints = map[string]string{
	"subfinder": "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
	"httpx":     "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
	"nuclei":    "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
}

// preflight checks every required tool is in PATH and prints a clear,
// actionable error listing exactly what's missing and how to install it.
func preflight() error {
	var missing []string
	for _, t := range requiredTools {
		if _, err := exec.LookPath(t); err != nil {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	var b strings.Builder
	b.WriteString("missing required tool(s) in PATH:\n")
	for _, t := range missing {
		b.WriteString(fmt.Sprintf("  - %s\n      install: %s\n", t, installHints[t]))
	}
	b.WriteString("\ninstall the tool(s) above (and ensure $GOPATH/bin or $GOBIN is in PATH), then re-run.")
	return fmt.Errorf("%s", b.String())
}

// run executes the three stages in sequence, writing stage artifacts and the
// aggregated report into cfg.outputDir.
func run(cfg config, rep *report) {
	ui := newUI(cfg.noColor)

	// --- Stage 1: subfinder --------------------------------------------------
	ui.stage(1, 3, "subdomain enumeration (subfinder)")
	subs, err := runSubfinder(cfg)
	if err != nil {
		ui.fail(fmt.Sprintf("subfinder failed: %v", err))
		os.Exit(1)
	}
	rep.Subdomains = subs
	rep.Stats.SubdomainCount = len(subs)
	writeLines(filepath.Join(cfg.outputDir, "subdomains.txt"), subs)
	ui.ok(fmt.Sprintf("found %d subdomains", len(subs)))

	if len(subs) == 0 {
		ui.warn("no subdomains found; nothing to probe. writing report and exiting.")
		finalize(cfg, rep, ui)
		return
	}

	// --- Stage 2: httpx ------------------------------------------------------
	ui.stage(2, 3, "probing live hosts (httpx)")
	hosts, httpxRaw, err := runHttpx(cfg, subs)
	if err != nil {
		ui.fail(fmt.Sprintf("httpx failed: %v", err))
		os.Exit(1)
	}
	rep.LiveHosts = hosts
	rep.Stats.LiveHostCount = len(hosts)
	writeString(filepath.Join(cfg.outputDir, "httpx.json"), httpxRaw)
	ui.ok(fmt.Sprintf("%d live hosts", len(hosts)))

	if len(hosts) == 0 {
		ui.warn("no live hosts; skipping nuclei. writing report and exiting.")
		finalize(cfg, rep, ui)
		return
	}

	// --- Stage 3: nuclei -----------------------------------------------------
	ui.stage(3, 3, "vulnerability scan (nuclei)")
	findings, nucleiRaw, err := runNuclei(cfg, hosts)
	if err != nil {
		// nuclei returning non-zero on findings is normal; runNuclei already
		// distinguishes a real error from "it just found stuff".
		ui.fail(fmt.Sprintf("nuclei failed: %v", err))
		os.Exit(1)
	}
	rep.Findings = findings
	rep.Stats.FindingCount = len(findings)
	for _, f := range findings {
		rep.SeverityCount[normalizeSeverity(f.Severity)]++
	}
	writeString(filepath.Join(cfg.outputDir, "nuclei.json"), nucleiRaw)
	ui.ok(fmt.Sprintf("%d findings", len(findings)))

	finalize(cfg, rep, ui)
}

// finalize writes report.json and prints the human-readable summary.
func finalize(cfg config, rep *report, ui *ui) {
	path := filepath.Join(cfg.outputDir, "report.json")
	if err := writeJSON(path, rep); err != nil {
		ui.fail(fmt.Sprintf("could not write report.json: %v", err))
		os.Exit(1)
	}
	ui.summary(rep, cfg.outputDir)
}

// writeLines writes one string per line.
func writeLines(path string, lines []string) {
	f, err := os.Create(path)
	if err != nil {
		return
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
	w.Flush()
}

func writeString(path, s string) {
	_ = os.WriteFile(path, []byte(s), 0o644)
}
