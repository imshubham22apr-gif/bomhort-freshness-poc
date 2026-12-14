package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"

	"github.com/seebom-labs/bomhort/backend/internal/freshness"
)

func main() {
	live := flag.Bool("live", false, "opt-in to live deps.dev API calls instead of deterministic local fixtures")
	sbomPath := flag.String("sbom", "", "optional path to a CycloneDX JSON SBOM file to extract npm packages from")
	outPath := flag.String("out", "freshness-report.json", "output JSON report path")
	flag.Parse()

	baseURL := "https://api.deps.dev"
	mode := "live"
	var srv *httptest.Server
	if !*live {
		mode = "synthetic-fixture"
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v3/systems/npm/packages/lodash":
				w.Write([]byte(`{"versions":[{"versionKey":{"version":"4.17.21"},"isDefault":true}]}`))
			case "/v3/systems/npm/packages/express":
				w.Write([]byte(`{"versions":[{"versionKey":{"version":"4.21.0"},"isDefault":true}]}`))
			case "/v3/systems/npm/packages/unknown-internal-pkg":
				w.WriteHeader(http.StatusNotFound)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		defer srv.Close()
		baseURL = srv.URL
	}

	corpus := []freshness.PackageRef{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		{Ecosystem: "npm", Name: "express", Version: "4.18.0"},
		{Ecosystem: "npm", Name: "express", Version: "3.21.2"},
		{Ecosystem: "npm", Name: "unknown-internal-pkg", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "transient-error-pkg", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "bad-semver", Version: "invalid"},
	}

	ev := freshness.NewEvaluator(baseURL)
	rep := ev.EvaluateCorpus(context.Background(), corpus, mode)

	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal error: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, data, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write error: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Mode=%s Occurrences=%d Unique=%d Requests=%d CacheHits=%d ElapsedMs=%d\n",
		rep.Mode, rep.Metrics.TotalOccurrences, rep.Metrics.UniquePackages,
		rep.Metrics.SourceRequests, rep.Metrics.CacheHits, rep.Metrics.ElapsedMs)
	fmt.Printf("States: %v\n", rep.Metrics.ByState)
}
