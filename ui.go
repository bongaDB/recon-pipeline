package main

import (
	"fmt"
	"os"
	"strings"
)

// ui handles all terminal output: stage banners and the final summary.
// Colour is auto-disabled when stdout is not a terminal or -no-color is set.
type ui struct {
	color bool
}

// ANSI colours.
const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cRed    = "\033[31m"
	cCyan   = "\033[36m"
	cGrey   = "\033[90m"
)

func newUI(noColor bool) *ui {
	useColor := !noColor
	// Don't emit colour codes when piped/redirected.
	if fi, err := os.Stdout.Stat(); err == nil {
		if (fi.Mode() & os.ModeCharDevice) == 0 {
			useColor = false
		}
	}
	return &ui{color: useColor}
}

func (u *ui) c(code, s string) string {
	if !u.color {
		return s
	}
	return code + s + cReset
}

func (u *ui) stage(n, total int, label string) {
	fmt.Printf("%s %s\n",
		u.c(cCyan+cBold, fmt.Sprintf("[%d/%d]", n, total)),
		u.c(cBold, label),
	)
}

func (u *ui) ok(msg string) {
	fmt.Printf("  %s %s\n", u.c(cGreen, "✓"), msg)
}

func (u *ui) warn(msg string) {
	fmt.Printf("  %s %s\n", u.c(cYellow, "!"), msg)
}

func (u *ui) fail(msg string) {
	fmt.Fprintf(os.Stderr, "  %s %s\n", u.c(cRed, "✗"), msg)
}

// severity order + colour for the summary table.
var severityOrder = []string{"critical", "high", "medium", "low", "info", "unknown"}

func (u *ui) severityColor(sev string) string {
	switch sev {
	case "critical":
		return cRed + cBold
	case "high":
		return cRed
	case "medium":
		return cYellow
	case "low":
		return cCyan
	default:
		return cGrey
	}
}

// summary prints the human-readable end report.
func (u *ui) summary(rep *report, outDir string) {
	fmt.Println()
	fmt.Println(u.c(cBold, "──────── recon summary ────────"))
	fmt.Printf("domain       : %s\n", rep.Domain)
	fmt.Printf("subdomains   : %d\n", rep.Stats.SubdomainCount)
	fmt.Printf("live hosts   : %d\n", rep.Stats.LiveHostCount)
	fmt.Printf("findings     : %d\n", rep.Stats.FindingCount)

	if rep.Stats.FindingCount > 0 {
		fmt.Println(u.c(cBold, "\nfindings by severity:"))
		for _, sev := range severityOrder {
			if n, ok := rep.SeverityCount[sev]; ok && n > 0 {
				bar := ""
				for i := 0; i < n && i < 40; i++ {
					bar += "▇"
				}
				fmt.Printf("  %-9s %3d  %s\n",
					sev,
					n,
					u.c(u.severityColor(sev), bar),
				)
			}
		}
	}

	// List only the artifacts that were actually produced this run.
	// subdomains.txt and report.json are always written; the httpx/nuclei
	// JSON only exist if their stages ran.
	files := []string{"subdomains.txt"}
	if rep.Stats.LiveHostCount > 0 {
		files = append(files, "httpx.json")
	}
	if rep.Stats.FindingCount > 0 {
		files = append(files, "nuclei.json")
	}
	files = append(files, "report.json")

	fmt.Printf("\nreport written to %s\n", u.c(cBold, outDir+"/"))
	fmt.Printf("  %s\n", u.c(cGrey, strings.Join(files, "  ")))
}
