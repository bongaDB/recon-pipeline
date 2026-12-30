# recon-pipeline

A single-binary CLI that orchestrates a **subfinder → httpx → nuclei** recon
workflow and produces a structured report. It does **not** reimplement those
tools — it shells out to them, streams their output, and aggregates the results
into JSON plus a human-readable summary.

![example output](demo/output.png)

## Why

Running the three tools by hand (and wiring their output together each time) is
repetitive. This wraps them with sane UX: one command, a progress view per
stage, clear errors when a tool is missing, and a tidy report directory.

## Dependencies

- **Go 1.21+** to build (standard library only — no third-party Go modules).
- The three external tools must be installed and in `PATH`:

  ```bash
  go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
  go install github.com/projectdiscovery/httpx/cmd/httpx@latest
  go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  # ensure $(go env GOPATH)/bin is in your PATH
  ```

  `recon-pipeline` checks for all three on startup and prints exactly which are
  missing (and the install command) before doing anything.

## Build

```bash
go build -o recon-pipeline .
# or install into GOPATH/bin:
go install .
```

## Usage

```bash
./recon-pipeline -d example.com
```

Flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `-d` | — | **Required.** Target domain to enumerate. |
| `--output-dir` | `recon-output` | Directory for the report files. |
| `--severity-filter` | _(none)_ | nuclei severities to keep, comma-separated, e.g. `high,critical`. Passed through to `nuclei -severity`. |
| `--threads` | `25` | Concurrency. Passed through to `httpx -threads` and `nuclei -c`. |
| `--no-color` | `false` | Disable ANSI colour in the summary. |

Example:

```bash
./recon-pipeline -d example.com \
  --output-dir ./acme-recon \
  --severity-filter medium,high,critical \
  --threads 50
```

## Output

Written into `--output-dir`:

| File | Contents |
| --- | --- |
| `subdomains.txt` | Deduplicated subdomains from subfinder (one per line). |
| `httpx.json` | Raw httpx JSONL for every live host. |
| `nuclei.json` | Raw nuclei JSONL for every finding. |
| `report.json` | Aggregated report: domain, subdomains, live hosts, findings, severity counts, stats. |

Plus the human-readable summary printed to the terminal (counts + findings
broken down by severity, as in the screenshot).

`report.json` shape:

```json
{
  "domain": "example.com",
  "generated_at": "2026-12-31T00:00:00Z",
  "subdomains": ["www.example.com", "..."],
  "live_hosts": [{"url": "https://www.example.com", "status_code": 200, "title": "Home", "webserver": "nginx"}],
  "findings": [{"template-id": "default-login", "host": "http://admin.example.com", "severity": "high", "name": "Default creds"}],
  "severity_count": {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1},
  "stats": {"subdomain_count": 4, "live_host_count": 3, "finding_count": 5}
}
```

## Design notes

- **No reinvention.** Each stage runs the real tool via `os/exec` and parses its
  JSON/line output. Concurrency is delegated to the tools' own flags
  (`httpx -threads`, `nuclei -c`) rather than wrapping another worker pool on top
  — one layer of parallelism, not two.
- **Graceful degradation.** If subfinder returns nothing, or no hosts are live,
  the pipeline stops early, still writes `report.json`, and tells you why instead
  of crashing. Missing tools are caught up front by the preflight check.
- **Standard library only.** No external Go dependencies, so `go build` with no
  module downloads produces a portable static-ish binary.

## Scope / disclaimer

For authorized reconnaissance only. subfinder/httpx/nuclei actively query and
probe the target; run this only against assets you own or are authorized to test.

## Testing status

Built and exercised end-to-end against mock `subfinder`/`httpx`/`nuclei`
binaries (stubbed JSON output) to verify: preflight on missing tools, the full
three-stage flow, subdomain dedup, flag pass-through (`--severity-filter`,
`--threads`), JSON + summary aggregation, and graceful handling of empty
results. `go vet` and `gofmt` are clean. The real tools were not run against a
live target in the build environment — do that on your authorized scope.

## License

MIT
