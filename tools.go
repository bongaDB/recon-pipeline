package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// runSubfinder enumerates subdomains. subfinder -silent prints one host per
// line on stdout.
func runSubfinder(cfg config) ([]string, error) {
	cmd := exec.Command("subfinder", "-d", cfg.domain, "-silent")
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%v: %s", err, strings.TrimSpace(errBuf.String()))
	}

	var subs []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024) // allow long lines
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" && !seen[line] {
			seen[line] = true
			subs = append(subs, line)
		}
	}
	return subs, sc.Err()
}

// runHttpx probes the subdomains for live HTTP(S) services. We feed the
// subdomain list on stdin and ask httpx for JSON lines (-json -silent).
// httpx's own -threads handles concurrency, so we pass cfg.threads through
// instead of parallelising on top of it.
func runHttpx(cfg config, subs []string) ([]liveHost, string, error) {
	cmd := exec.Command("httpx",
		"-silent",
		"-json",
		"-threads", strconv.Itoa(cfg.threads),
	)
	cmd.Stdin = strings.NewReader(strings.Join(subs, "\n"))

	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return nil, "", fmt.Errorf("%v: %s", err, strings.TrimSpace(errBuf.String()))
	}

	raw := out.String()
	var hosts []liveHost
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var h liveHost
		if err := json.Unmarshal([]byte(line), &h); err != nil {
			// A malformed line shouldn't kill the run; skip it.
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts, raw, nil
}

// runNuclei scans the live hosts. We pass the live URLs on stdin and request
// JSONL output (-jsonl). nuclei exits non-zero when it finds things with some
// flag combinations / versions; we treat "process ran but produced parseable
// output" as success and only surface a hard error when it produced nothing
// and failed to start.
func runNuclei(cfg config, hosts []liveHost) ([]finding, string, error) {
	args := []string{
		"-silent",
		"-jsonl",
		"-c", strconv.Itoa(cfg.threads), // nuclei concurrency flag is -c
	}
	if cfg.severityFilter != "" {
		args = append(args, "-severity", cfg.severityFilter)
	}
	cmd := exec.Command("nuclei", args...)

	urls := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h.URL != "" {
			urls = append(urls, h.URL)
		}
	}
	cmd.Stdin = strings.NewReader(strings.Join(urls, "\n"))

	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	runErr := cmd.Run()

	raw := out.String()
	var findings []finding
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 2*1024*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var f finding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			continue
		}
		findings = append(findings, f)
	}

	// If we parsed any findings, the run succeeded regardless of exit code.
	if len(findings) > 0 {
		return findings, raw, nil
	}
	// No findings AND the process errored with no output => a real failure
	// (bad flags, nuclei crash). No findings with clean exit => just nothing found.
	if runErr != nil && strings.TrimSpace(raw) == "" {
		return nil, "", fmt.Errorf("%v: %s", runErr, strings.TrimSpace(errBuf.String()))
	}
	return findings, raw, nil
}

// normalizeSeverity lowercases and defaults empty/unknown to "unknown".
func normalizeSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "info", "low", "medium", "high", "critical":
		return s
	default:
		return "unknown"
	}
}
