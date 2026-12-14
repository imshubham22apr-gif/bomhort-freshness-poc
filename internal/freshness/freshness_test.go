package freshness

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSemverAndClassification(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/systems/npm/packages/lodash":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"4.17.21"},"isDefault":true}]}`))
		case "/v3/systems/npm/packages/%40babel%2Fcore", "/v3/systems/npm/packages/@babel/core":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"7.26.0"},"isDefault":true}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ev := NewEvaluator(srv.URL)
	ev.Sleep = func(context.Context, time.Duration) error { return nil }

	pkgs := []PackageRef{
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", Location: "components[0]"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21", Location: "components[1]"},
		{Ecosystem: "npm", Name: "lodash", Version: "v4.17.21+build.1", Location: "components[2]"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", Location: "components[3]"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.16.0", Location: "components[4]"},
		{Ecosystem: "npm", Name: "lodash", Version: "3.10.1", Location: "components[5]"},
		{Ecosystem: "npm", Name: "lodash", Version: "5.0.0", Location: "components[6]"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17.21-rc.1", Location: "components[7]"},
		{Ecosystem: "npm", Name: "lodash", Version: "4.17", Location: "components[8]"},
		{Ecosystem: "npm", Name: "@babel/core", Version: "7.25.0", Location: "components[9]"},
		{Ecosystem: "pypi", Name: "requests", Version: "2.31.0", Location: "components[10]"},
	}

	rep := ev.EvaluateCorpus(context.Background(), pkgs, "synthetic-fixture")
	if rep.Metrics.TotalOccurrences != len(pkgs) {
		t.Fatalf("TotalOccurrences=%d, want %d", rep.Metrics.TotalOccurrences, len(pkgs))
	}
	if rep.Metrics.UniquePackagesQueried != 2 {
		t.Fatalf("UniquePackagesQueried=%d, want 2 (lodash, @babel/core)", rep.Metrics.UniquePackagesQueried)
	}
	if rep.Metrics.SourceRequests != 2 {
		t.Fatalf("SourceRequests=%d, want 2", rep.Metrics.SourceRequests)
	}

	got := make(map[string]State)
	for _, r := range rep.Results {
		got[r.Package.Name+"@"+r.Package.Version] = r.State
	}

	want := map[string]State{
		"lodash@4.17.21":          StateCurrent,
		"lodash@v4.17.21+build.1": StateCurrent,
		"lodash@4.17.20":          StatePatchBehind,
		"lodash@4.16.0":           StateMinorBehind,
		"lodash@3.10.1":           StateMajorBehind,
		"lodash@5.0.0":            StateAheadOfDefault,
		"lodash@4.17.21-rc.1":     StateUnsupported,
		"lodash@4.17":             StateUnsupported,
		"@babel/core@7.25.0":      StateMinorBehind,
		"requests@2.31.0":         StateUnsupported,
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("state[%s] = %s, want %s", k, got[k], w)
		}
	}
}

func TestHTTPTransientRetryAndNoNegativeCache(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		switch n {
		case 1, 2, 3:
			// Exhaust MaxRetries=2 on first EvaluateCorpus -> not_evaluated
			w.WriteHeader(http.StatusServiceUnavailable)
		case 4:
			// Next EvaluateCorpus: 429 then 200
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":true}]}`))
		}
	}))
	defer srv.Close()

	ev := NewEvaluator(srv.URL)
	ev.Sleep = func(context.Context, time.Duration) error { return nil }

	pkg := []PackageRef{{Ecosystem: "npm", Name: "flaky-pkg", Version: "1.0.0"}}
	rep1 := ev.EvaluateCorpus(context.Background(), pkg, "synthetic-fixture")
	if rep1.Results[0].State != StateNotEvaluated {
		t.Fatalf("rep1 state=%s, want not_evaluated", rep1.Results[0].State)
	}

	// Because 503 is never negative-cached, a second evaluation must retry and succeed.
	rep2 := ev.EvaluateCorpus(context.Background(), pkg, "synthetic-fixture")
	if rep2.Results[0].State != StateCurrent {
		t.Fatalf("rep2 state=%s, want current", rep2.Results[0].State)
	}
	if rep2.Metrics.Retries != 1 {
		t.Fatalf("rep2 retries=%d, want 1", rep2.Metrics.Retries)
	}
}

func TestInvalidProviderResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/systems/npm/packages/bad-json":
			w.Write([]byte(`{not json`))
		case "/v3/systems/npm/packages/empty-versions":
			w.Write([]byte(`{"versions":[]}`))
		case "/v3/systems/npm/packages/no-default":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":false}]}`))
		case "/v3/systems/npm/packages/multi-default":
			w.Write([]byte(`{"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":true},{"versionKey":{"version":"2.0.0"},"isDefault":true}]}`))
		case "/v3/systems/npm/packages/missing-pkg":
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ev := NewEvaluator(srv.URL)
	ev.Sleep = func(context.Context, time.Duration) error { return nil }

	pkgs := []PackageRef{
		{Ecosystem: "npm", Name: "bad-json", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "empty-versions", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "no-default", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "multi-default", Version: "1.0.0"},
		{Ecosystem: "npm", Name: "missing-pkg", Version: "1.0.0"},
	}
	rep := ev.EvaluateCorpus(context.Background(), pkgs, "synthetic-fixture")
	for _, r := range rep.Results {
		if r.Package.Name == "missing-pkg" {
			if r.State != StateNoRecord {
				t.Errorf("missing-pkg state=%s, want no_record", r.State)
			}
		} else if r.State != StateNotEvaluated {
			t.Errorf("%s state=%s, want not_evaluated", r.Package.Name, r.State)
		}
	}
}

func TestCacheTTLExpiryAndCancellation(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Write([]byte(`{"versions":[{"versionKey":{"version":"1.0.0"},"isDefault":true}]}`))
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	ev := NewEvaluator(srv.URL)
	ev.Now = func() time.Time { return now }

	pkg := []PackageRef{{Ecosystem: "npm", Name: "cached-pkg", Version: "1.0.0"}}
	_ = ev.EvaluateCorpus(context.Background(), pkg, "synthetic-fixture")
	_ = ev.EvaluateCorpus(context.Background(), pkg, "synthetic-fixture")
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("calls=%d, want 1 before TTL expiry", calls)
	}

	now = now.Add(20 * time.Minute)
	_ = ev.EvaluateCorpus(context.Background(), pkg, "synthetic-fixture")
	if atomic.LoadInt32(&calls) != 2 {
		t.Fatalf("calls=%d, want 2 after TTL expiry", calls)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep := ev.EvaluateCorpus(ctx, []PackageRef{{Ecosystem: "npm", Name: "canceled-pkg", Version: "1.0.0"}}, "synthetic-fixture")
	if rep.Results[0].State != StateNotEvaluated {
		t.Fatalf("canceled state=%s, want not_evaluated", rep.Results[0].State)
	}
}
