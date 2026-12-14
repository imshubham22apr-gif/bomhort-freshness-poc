package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	"github.com/imshubham22apr-gif/bomhort-freshness-poc/internal/freshness"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("freshness-harness", flag.ContinueOnError)
	fs.SetOutput(stderr)
	live := fs.Bool("live", false, "opt-in to live deps.dev API calls instead of deterministic local fixtures")
	sbomPath := fs.String("sbom", "testdata/synthetic-npm.cdx.json", "path to a CycloneDX JSON SBOM file")
	outPath := fs.String("out", "out/freshness-report.json", "output JSON report path")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *sbomPath == "" {
		fmt.Fprintln(stderr, "error: -sbom path must not be empty")
		return 1
	}

	summary, err := freshness.ParseCycloneDXFile(*sbomPath)
	if err != nil {
		fmt.Fprintf(stderr, "sbom parse error: %v\n", err)
		return 1
	}

	baseURL := "https://api.deps.dev"
	mode := "live"
	var srv *httptest.Server
	if !*live {
		mode = "synthetic-fixture"
		srv = newFixtureServer()
		defer srv.Close()
		baseURL = srv.URL
	}

	ev := freshness.NewEvaluator(baseURL)
	if *live {
		ev.MinInterval = 50 * time.Millisecond
	} else {
		ev.Sleep = func(context.Context, time.Duration) error { return nil }
	}

	rep := ev.EvaluateCorpus(context.Background(), summary.Packages, mode)
	rep.InputPath = filepath.ToSlash(*sbomPath)
	rep.InputSHA256 = summary.InputSHA256
	rep.ExcludedComponents = summary.ExcludedComponents
	rep.Metrics.TotalBOMComponents = summary.TotalComponents
	rep.Metrics.WithPURL = summary.WithPURL
	rep.Metrics.EligibleNPM = summary.EligibleNPM

	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "marshal error: %v\n", err)
		return 1
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Fprintf(stderr, "mkdir error: %v\n", err)
			return 1
		}
	}
	if err := os.WriteFile(*outPath, data, 0644); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 1
	}

	fmt.Fprintf(stdout, "Input=%s Format=%s/%s SHA256=%s\n",
		rep.InputPath, summary.Format, summary.SpecVersion, summary.InputSHA256)
	fmt.Fprintf(stdout, "BOMComponents=%d WithPURL=%d EligibleNPM=%d Excluded=%d\n",
		summary.TotalComponents, summary.WithPURL, summary.EligibleNPM, len(summary.ExcludedComponents))
	fmt.Fprintf(stdout, "Mode=%s Occurrences=%d UniqueVersions=%d UniqueQueried=%d Requests=%d Successful=%d Retries=%d CacheHits=%d ElapsedMs=%d\n",
		rep.Mode, rep.Metrics.TotalOccurrences, rep.Metrics.UniquePackages, rep.Metrics.UniquePackagesQueried,
		rep.Metrics.SourceRequests, rep.Metrics.SuccessfulResponses, rep.Metrics.Retries, rep.Metrics.CacheHits, rep.Metrics.ElapsedMs)
	fmt.Fprintf(stdout, "States: %v (CoverageDenominator=%d)\n", rep.Metrics.ByState, summary.TotalComponents)
	return 0
}

func newFixtureServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/systems/npm/packages/lodash":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"4.17.21"},"isDefault":true}]}`))
		case "/v3/systems/npm/packages/express":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"4.21.0"},"isDefault":true}]}`))
		case "/v3/systems/npm/packages/%40babel%2Fcore", "/v3/systems/npm/packages/@babel/core":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"7.26.0"},"isDefault":true}]}`))
		case "/v3/systems/npm/packages/unknown-internal-pkg":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
}
