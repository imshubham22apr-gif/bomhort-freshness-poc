package freshness

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEvaluateCorpus_AllStatesAndDedup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/systems/npm/packages/lodash":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"4.17.21"},"isDefault":true}]}`))
		case "/v3/systems/npm/packages/express":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"4.21.0"},"isDefault":true}]}`))
		case "/v3/systems/npm/packages/missing-pkg":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	ev := NewEvaluator(srv.URL)
	ev.Now = func() time.Time { return time.Date(2026, 12, 14, 7, 0, 0, 0, time.UTC) }

	corpus := []PackageRef{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},      // current
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21"},      // duplicate -> cache hit
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},      // patch_behind
		{Ecosystem: "npm", Name: "express", Version: "4.18.0"},      // minor_behind
		{Ecosystem: "npm", Name: "express", Version: "3.0.0"},       // major_behind
		{Ecosystem: "npm", Name: "missing-pkg", Version: "1.0.0"},   // no_record
		{Ecosystem: "npm", Name: "error-pkg", Version: "1.0.0"},     // not_evaluated
		{Ecosystem: "npm", Name: "bad-ver", Version: "not-a-semver"},// unsupported
		{Ecosystem: "pypi", Name: "requests", Version: "2.31.0"},    // unsupported
	}

	rep := ev.EvaluateCorpus(context.Background(), corpus, "fixture")
	if rep.Metrics.TotalOccurrences != 9 {
		t.Fatalf("expected 9 occurrences, got %d", rep.Metrics.TotalOccurrences)
	}
	if rep.Metrics.UniquePackages != 8 {
		t.Fatalf("expected 8 unique packages, got %d", rep.Metrics.UniquePackages)
	}
	if rep.Metrics.CacheHits != 3 {
		t.Fatalf("expected 3 cache hits (1 exact + 2 package-level), got %d", rep.Metrics.CacheHits)
	}
	if rep.Metrics.SourceRequests != 4 {
		t.Fatalf("expected 4 source requests, got %d", rep.Metrics.SourceRequests)
	}
	if rep.Metrics.ByState[StateCurrent] != 1 ||
		rep.Metrics.ByState[StatePatchBehind] != 1 ||
		rep.Metrics.ByState[StateMinorBehind] != 1 ||
		rep.Metrics.ByState[StateMajorBehind] != 1 ||
		rep.Metrics.ByState[StateNoRecord] != 1 ||
		rep.Metrics.ByState[StateNotEvaluated] != 1 ||
		rep.Metrics.ByState[StateUnsupported] != 2 {
		t.Fatalf("unexpected state counts: %+v", rep.Metrics.ByState)
	}
}
