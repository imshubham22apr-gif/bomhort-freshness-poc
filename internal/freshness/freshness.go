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
	"time"
)

// State represents the honest freshness evaluation state for a package version.
type State string

const (
	StateCurrent      State = "current"
	StatePatchBehind  State = "patch_behind"
	StateMinorBehind  State = "minor_behind"
	StateMajorBehind  State = "major_behind"
	StateNoRecord     State = "no_record"
	StateUnsupported  State = "unsupported"
	StateNotEvaluated State = "not_evaluated"
)

// PackageRef identifies a single SBOM package occurrence.
type PackageRef struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// Result records the freshness evaluation for a unique package/version.
type Result struct {
	Package       PackageRef `json:"package"`
	State         State      `json:"state"`
	LatestVersion string     `json:"latest_version,omitempty"`
	Source        string     `json:"source"`
	FetchedAt     string     `json:"fetched_at"`
	Error         string     `json:"error,omitempty"`
}

// Metrics summarizes deduplication, cache, and coverage counts.
type Metrics struct {
	TotalOccurrences int           `json:"total_occurrences"`
	UniquePackages   int           `json:"unique_packages"`
	SourceRequests   int           `json:"source_requests"`
	CacheHits        int           `json:"cache_hits"`
	ByState          map[State]int `json:"by_state"`
	ElapsedMs        int64         `json:"elapsed_ms"`
}

// Report is the machine-readable output of the coverage harness.
type Report struct {
	Mode      string   `json:"mode"`
	Generated string   `json:"generated_at"`
	Metrics   Metrics  `json:"metrics"`
	Results   []Result `json:"results"`
}

const maxResponseBytes = 1 << 20 // 1 MiB

// Evaluator queries a deps.dev-compatible HTTP API with bounded timeouts and caching.
type Evaluator struct {
	BaseURL string
	Client  *http.Client
	Now     func() time.Time
}

// NewEvaluator constructs an Evaluator with safe defaults.
func NewEvaluator(baseURL string) *Evaluator {
	return &Evaluator{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Client:  &http.Client{Timeout: 5 * time.Second},
		Now:     func() time.Time { return time.Now().UTC() },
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
	start := time.Now()
	cache := make(map[string]Result)
	metrics := Metrics{
		TotalOccurrences: len(pkgs),
		ByState:          make(map[State]int),
	}
	pkgCache := make(map[string]string) // key: ecosystem|name -> latestVersion (or "" if no_record)
	var results []Result

	for _, p := range pkgs {
		key := strings.ToLower(p.Ecosystem) + "|" + p.Name + "|" + p.Version
		if _, ok := cache[key]; ok {
			metrics.CacheHits++
			continue
		}

		res := e.evaluateOne(ctx, p, pkgCache, &metrics.SourceRequests, &metrics.CacheHits)
		cache[key] = res
		results = append(results, res)
		metrics.UniquePackages++
		metrics.ByState[res.State]++
	}

	metrics.ElapsedMs = time.Since(start).Milliseconds()
	return Report{
		Mode:      mode,
		Generated: e.Now().Format(time.RFC3339),
		Metrics:   metrics,
		Results:   results,
	}
}

func (e *Evaluator) evaluateOne(ctx context.Context, p PackageRef, pkgCache map[string]string, reqCount, cacheHits *int) Result {
	nowStr := e.Now().Format(time.RFC3339)
	if strings.ToLower(p.Ecosystem) != "npm" {
		return Result{Package: p, State: StateUnsupported, Source: "deps.dev", FetchedAt: nowStr, Error: "ecosystem outside POC scope"}
	}
	curMaj, curMin, curPat, ok := parseSemver(p.Version)
	if !ok {
		return Result{Package: p, State: StateUnsupported, Source: "deps.dev", FetchedAt: nowStr, Error: "unparseable or prerelease semver"}
	}

	pkgKey := strings.ToLower(p.Ecosystem) + "|" + p.Name
	latest, cached := pkgCache[pkgKey]
	if cached {
		*cacheHits++
	} else {
		*reqCount++
		endpoint := fmt.Sprintf("%s/v3/systems/npm/packages/%s", e.BaseURL, url.PathEscape(p.Name))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return Result{Package: p, State: StateNotEvaluated, Source: "deps.dev", FetchedAt: nowStr, Error: err.Error()}
		}
		resp, err := e.Client.Do(req)
		if err != nil {
			return Result{Package: p, State: StateNotEvaluated, Source: "deps.dev", FetchedAt: nowStr, Error: err.Error()}
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusNotFound {
			pkgCache[pkgKey] = ""
			return Result{Package: p, State: StateNoRecord, Source: "deps.dev", FetchedAt: nowStr}
		}
		if resp.StatusCode != http.StatusOK {
			return Result{Package: p, State: StateNotEvaluated, Source: "deps.dev", FetchedAt: nowStr, Error: fmt.Sprintf("http %d", resp.StatusCode)}
		}

		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		if err != nil {
			return Result{Package: p, State: StateNotEvaluated, Source: "deps.dev", FetchedAt: nowStr, Error: err.Error()}
		}

		var parsed depsDevPackageResp
		if err := json.Unmarshal(body, &parsed); err != nil {
			return Result{Package: p, State: StateNotEvaluated, Source: "deps.dev", FetchedAt: nowStr, Error: err.Error()}
		}

		for _, v := range parsed.Versions {
			if v.IsDefault {
				latest = v.VersionKey.Version
				break
			}
		}
		if latest == "" && len(parsed.Versions) > 0 {
			latest = parsed.Versions[len(parsed.Versions)-1].VersionKey.Version
		}
		pkgCache[pkgKey] = latest
	}
	if latest == "" {
		return Result{Package: p, State: StateNoRecord, Source: "deps.dev", FetchedAt: nowStr}
	}

	latMaj, latMin, latPat, ok := parseSemver(latest)
	if !ok {
		return Result{Package: p, State: StateUnsupported, LatestVersion: latest, Source: "deps.dev", FetchedAt: nowStr, Error: "unparseable latest semver"}
	}

	state := compareSemver(curMaj, curMin, curPat, latMaj, latMin, latPat)
	return Result{Package: p, State: state, LatestVersion: latest, Source: "deps.dev", FetchedAt: nowStr}
}

func parseSemver(v string) (int, int, int, bool) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if strings.ContainsAny(v, "-+") {
		// Prerelease or build-metadata versions are not compared as release semver.
		return 0, 0, 0, false
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return 0, 0, 0, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	return maj, min, pat, true
}

func compareSemver(cMaj, cMin, cPat, lMaj, lMin, lPat int) State {
	if lMaj > cMaj {
		return StateMajorBehind
	}
	if lMaj == cMaj && lMin > cMin {
		return StateMinorBehind
	}
	if lMaj == cMaj && lMin == cMin && lPat > cPat {
		return StatePatchBehind
	}
	return StateCurrent
}
