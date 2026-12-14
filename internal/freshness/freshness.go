package freshness

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blang/semver/v4"
)

// State represents the honest freshness evaluation state for a package version.
type State string

const (
	StateCurrent        State = "current"
	StatePatchBehind    State = "patch_behind"
	StateMinorBehind    State = "minor_behind"
	StateMajorBehind    State = "major_behind"
	StateAheadOfDefault State = "ahead_of_default"
	StateNoRecord       State = "no_record"
	StateUnsupported    State = "unsupported"
	StateNotEvaluated   State = "not_evaluated"
)

// PackageRef identifies a single SBOM package occurrence.
type PackageRef struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	BOMRef    string `json:"bom_ref,omitempty"`
	Location  string `json:"location,omitempty"`
}

// EnrichmentFact is a normalized provider response with provenance.
type EnrichmentFact struct {
	SourceName     string `json:"source_name"`
	SourceURL      string `json:"source_url,omitempty"`
	FetchedAt      string `json:"fetched_at"`
	SourceStatus   string `json:"source_status"` // ok, no_record, transient_error, invalid_response
	DefaultVersion string `json:"default_version,omitempty"`
	Error          string `json:"error,omitempty"`
	Retryable      bool   `json:"-"`
}

// PackageMetadataProvider abstracts package-level metadata lookup.
type PackageMetadataProvider interface {
	LookupPackage(ctx context.Context, ecosystem, name string) EnrichmentFact
}

// Result records the freshness evaluation for a unique package/version.
type Result struct {
	Package         PackageRef `json:"package"`
	OccurrenceCount int        `json:"occurrence_count"`
	Locations       []string   `json:"locations,omitempty"`
	State           State      `json:"state"`
	LatestVersion   string     `json:"latest_version,omitempty"`
	Source          string     `json:"source"`
	SourceURL       string     `json:"source_url,omitempty"`
	FetchedAt       string     `json:"fetched_at"`
	Error           string     `json:"error,omitempty"`
}

// Metrics summarizes deduplication, cache, and coverage counts.
type Metrics struct {
	TotalBOMComponents    int            `json:"total_bom_components,omitempty"`
	WithPURL              int            `json:"with_purl,omitempty"`
	EligibleNPM           int            `json:"eligible_npm,omitempty"`
	TotalOccurrences      int            `json:"total_occurrences"`
	UniquePackagesQueried int            `json:"unique_packages_queried"`
	UniquePackages        int            `json:"unique_packages"`
	SourceRequests        int            `json:"source_requests"`
	SuccessfulResponses   int            `json:"successful_responses"`
	Retries               int            `json:"retries"`
	CacheHits             int            `json:"cache_hits"`
	ByState               map[State]int  `json:"by_state"`
	NotEvaluatedReasons   map[string]int `json:"not_evaluated_reasons,omitempty"`
	ElapsedMs             int64          `json:"elapsed_ms"`
}

// Report is the machine-readable output of the coverage harness.
type Report struct {
	Mode               string              `json:"mode"`
	InputPath          string              `json:"input_path,omitempty"`
	InputSHA256        string              `json:"input_sha256,omitempty"`
	Generated          string              `json:"generated_at"`
	Metrics            Metrics             `json:"metrics"`
	Results            []Result            `json:"results"`
	ExcludedComponents []ExcludedComponent `json:"excluded_components,omitempty"`
}

const maxResponseBytes = 1 << 20 // 1 MiB

type cacheEntry struct {
	fact      EnrichmentFact
	expiresAt time.Time
}

// Evaluator queries a deps.dev-compatible HTTP API with bounded timeouts, retries, rate limiting, and caching.
type Evaluator struct {
	BaseURL     string
	Client      *http.Client
	Now         func() time.Time
	Sleep       func(ctx context.Context, d time.Duration) error
	PositiveTTL time.Duration
	NegativeTTL time.Duration
	MaxRetries  int
	MinInterval time.Duration

	mu          sync.Mutex
	pkgCache    map[string]cacheEntry
	lastRequest time.Time
}

// NewEvaluator constructs an Evaluator with safe defaults.
func NewEvaluator(baseURL string) *Evaluator {
	return &Evaluator{
		BaseURL:     strings.TrimRight(baseURL, "/"),
		Client:      &http.Client{Timeout: 5 * time.Second},
		Now:         func() time.Time { return time.Now().UTC() },
		Sleep:       sleepWithContext,
		PositiveTTL: 15 * time.Minute,
		NegativeTTL: 2 * time.Minute,
		MaxRetries:  2,
		pkgCache:    make(map[string]cacheEntry),
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type depsDevPackageResp struct {
	Versions []struct {
		VersionKey struct {
			Version string `json:"version"`
		} `json:"versionKey"`
		IsDefault bool `json:"isDefault"`
	} `json:"versions"`
}

// EvaluateCorpus evaluates a slice of package occurrences, deduplicating by (ecosystem, name, version).
func (e *Evaluator) EvaluateCorpus(ctx context.Context, pkgs []PackageRef, mode string) Report {
	start := e.Now()
	metrics := Metrics{
		TotalOccurrences:    len(pkgs),
		ByState:             make(map[State]int),
		NotEvaluatedReasons: make(map[string]int),
	}

	type occGroup struct {
		ref       PackageRef
		count     int
		locations []string
	}
	var order []string
	groups := make(map[string]*occGroup)
	queriedPkgs := make(map[string]bool)

	for _, p := range pkgs {
		key := strings.ToLower(p.Ecosystem) + "|" + p.Name + "|" + p.Version
		if g, ok := groups[key]; ok {
			g.count++
			if p.Location != "" {
				g.locations = append(g.locations, p.Location)
			}
			metrics.CacheHits++
			continue
		}
		var locs []string
		if p.Location != "" {
			locs = []string{p.Location}
		}
		groups[key] = &occGroup{ref: p, count: 1, locations: locs}
		order = append(order, key)
	}

	var results []Result
	for _, key := range order {
		g := groups[key]
		p := g.ref
		res := e.evaluateOne(ctx, p, queriedPkgs, &metrics)
		res.OccurrenceCount = g.count
		res.Locations = g.locations
		results = append(results, res)
		metrics.UniquePackages++
		metrics.ByState[res.State]++
		if res.State == StateNotEvaluated && res.Error != "" {
			metrics.NotEvaluatedReasons[res.Error]++
		}
	}

	metrics.UniquePackagesQueried = len(queriedPkgs)
	if len(metrics.NotEvaluatedReasons) == 0 {
		metrics.NotEvaluatedReasons = nil
	}
	metrics.ElapsedMs = e.Now().Sub(start).Milliseconds()
	if metrics.ElapsedMs < 0 {
		metrics.ElapsedMs = 0
	}

	return Report{
		Mode:      mode,
		Generated: e.Now().Format(time.RFC3339),
		Metrics:   metrics,
		Results:   results,
	}
}

func (e *Evaluator) evaluateOne(ctx context.Context, p PackageRef, queriedPkgs map[string]bool, metrics *Metrics) Result {
	nowStr := e.Now().Format(time.RFC3339)
	if strings.ToLower(p.Ecosystem) != "npm" {
		return Result{Package: p, State: StateUnsupported, Source: "deps.dev", FetchedAt: nowStr, Error: "ecosystem outside POC scope"}
	}
	curVer, err := parseStrictSemver(p.Version)
	if err != nil {
		return Result{Package: p, State: StateUnsupported, Source: "deps.dev", FetchedAt: nowStr, Error: err.Error()}
	}

	pkgKey := "npm|" + p.Name
	queriedPkgs[pkgKey] = true

	fact := e.lookupWithCacheAndRetry(ctx, p.Name, metrics)
	if fact.SourceStatus == "no_record" {
		return Result{Package: p, State: StateNoRecord, Source: fact.SourceName, SourceURL: fact.SourceURL, FetchedAt: fact.FetchedAt}
	}
	if fact.SourceStatus != "ok" {
		return Result{Package: p, State: StateNotEvaluated, Source: fact.SourceName, SourceURL: fact.SourceURL, FetchedAt: fact.FetchedAt, Error: fact.Error}
	}

	defVer, err := parseStrictSemver(fact.DefaultVersion)
	if err != nil {
		return Result{Package: p, State: StateUnsupported, LatestVersion: fact.DefaultVersion, Source: fact.SourceName, SourceURL: fact.SourceURL, FetchedAt: fact.FetchedAt, Error: "default version: " + err.Error()}
	}

	state := compareSemver(curVer, defVer)
	return Result{Package: p, State: state, LatestVersion: fact.DefaultVersion, Source: fact.SourceName, SourceURL: fact.SourceURL, FetchedAt: fact.FetchedAt}
}

func (e *Evaluator) lookupWithCacheAndRetry(ctx context.Context, name string, metrics *Metrics) EnrichmentFact {
	pkgKey := "npm|" + name
	now := e.Now()

	e.mu.Lock()
	if e.pkgCache == nil {
		e.pkgCache = make(map[string]cacheEntry)
	}
	if entry, ok := e.pkgCache[pkgKey]; ok && now.Before(entry.expiresAt) {
		e.mu.Unlock()
		metrics.CacheHits++
		return entry.fact
	}
	e.mu.Unlock()

	var fact EnrichmentFact
	for attempt := 0; attempt <= e.MaxRetries; attempt++ {
		if attempt > 0 {
			metrics.Retries++
		}
		e.waitRateLimit(ctx)
		if ctx.Err() != nil {
			return EnrichmentFact{
				SourceName:   "deps.dev",
				FetchedAt:    e.Now().Format(time.RFC3339),
				SourceStatus: "transient_error",
				Error:        ctx.Err().Error(),
			}
		}
		metrics.SourceRequests++
		var retryAfter time.Duration
		fact, retryAfter = e.fetchDepsDev(ctx, name)
		if fact.SourceStatus == "ok" || fact.SourceStatus == "no_record" {
			metrics.SuccessfulResponses++
			ttl := e.PositiveTTL
			if fact.SourceStatus == "no_record" {
				ttl = e.NegativeTTL
			}
			e.mu.Lock()
			e.pkgCache[pkgKey] = cacheEntry{fact: fact, expiresAt: e.Now().Add(ttl)}
			e.mu.Unlock()
			return fact
		}
		if !fact.Retryable || attempt == e.MaxRetries {
			return fact
		}
		backoff := retryAfter
		if backoff <= 0 {
			backoff = time.Duration(attempt+1) * 50 * time.Millisecond
		}
		if err := e.Sleep(ctx, backoff); err != nil {
			return EnrichmentFact{
				SourceName:   "deps.dev",
				SourceURL:    fact.SourceURL,
				FetchedAt:    e.Now().Format(time.RFC3339),
				SourceStatus: "transient_error",
				Error:        err.Error(),
			}
		}
	}
	return fact
}

func (e *Evaluator) waitRateLimit(ctx context.Context) {
	if e.MinInterval <= 0 {
		return
	}
	e.mu.Lock()
	since := e.Now().Sub(e.lastRequest)
	var wait time.Duration
	if !e.lastRequest.IsZero() && since < e.MinInterval {
		wait = e.MinInterval - since
	}
	e.lastRequest = e.Now().Add(wait)
	e.mu.Unlock()
	if wait > 0 {
		_ = e.Sleep(ctx, wait)
	}
}

func (e *Evaluator) fetchDepsDev(ctx context.Context, name string) (EnrichmentFact, time.Duration) {
	nowStr := e.Now().Format(time.RFC3339)
	endpoint := fmt.Sprintf("%s/v3/systems/npm/packages/%s", e.BaseURL, url.PathEscape(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "transient_error", Error: err.Error()}, 0
	}
	resp, err := e.Client.Do(req)
	if err != nil {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "transient_error", Error: err.Error(), Retryable: ctx.Err() == nil}, 0
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "no_record"}, 0
	}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		ra := parseRetryAfter(resp.Header.Get("Retry-After"))
		return EnrichmentFact{
			SourceName:   "deps.dev",
			SourceURL:    endpoint,
			FetchedAt:    nowStr,
			SourceStatus: "transient_error",
			Error:        fmt.Sprintf("http %d", resp.StatusCode),
			Retryable:    true,
		}, ra
	}
	if resp.StatusCode != http.StatusOK {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "transient_error", Error: fmt.Sprintf("http %d", resp.StatusCode)}, 0
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "transient_error", Error: err.Error()}, 0
	}

	var parsed depsDevPackageResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "invalid_response", Error: "malformed json: " + err.Error()}, 0
	}
	if len(parsed.Versions) == 0 {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "invalid_response", Error: "empty versions list"}, 0
	}

	var defaultVer string
	defaultCount := 0
	for _, v := range parsed.Versions {
		if v.IsDefault {
			defaultVer = v.VersionKey.Version
			defaultCount++
		}
	}
	if defaultCount == 0 {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "invalid_response", Error: "no isDefault version in response"}, 0
	}
	if defaultCount > 1 {
		return EnrichmentFact{SourceName: "deps.dev", SourceURL: endpoint, FetchedAt: nowStr, SourceStatus: "invalid_response", Error: "multiple isDefault versions in response"}, 0
	}

	return EnrichmentFact{
		SourceName:     "deps.dev",
		SourceURL:      endpoint,
		FetchedAt:      nowStr,
		SourceStatus:   "ok",
		DefaultVersion: defaultVer,
	}, 0
}

func parseRetryAfter(val string) time.Duration {
	if val == "" {
		return 0
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return 0
}

func parseStrictSemver(v string) (semver.Version, error) {
	trimmed := strings.TrimPrefix(strings.TrimSpace(v), "v")
	sv, err := semver.Parse(trimmed)
	if err != nil {
		return semver.Version{}, fmt.Errorf("unparseable semver %q", v)
	}
	if len(sv.Pre) > 0 {
		return semver.Version{}, fmt.Errorf("prerelease version outside stable comparison policy: %q", v)
	}
	return sv, nil
}

func compareSemver(cur, def semver.Version) State {
	if cur.EQ(def) {
		return StateCurrent
	}
	if cur.GT(def) {
		return StateAheadOfDefault
	}
	if def.Major > cur.Major {
		return StateMajorBehind
	}
	if def.Minor > cur.Minor {
		return StateMinorBehind
	}
	return StatePatchBehind
}
