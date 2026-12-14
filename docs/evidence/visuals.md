# Visual Evidence & Claim-to-Evidence Traceability

Date: 2026-12-14  
Data Mode: `synthetic-fixture` (offline `httptest.Server`, zero public network calls)  
Input: `testdata/synthetic-npm.cdx.json` (`CycloneDX/1.5`, SHA-256 `7c4cfb1e9f470f63fdbda77b5876120bf9f31c315fbe997ddb1fc9f69531bec3`)  
Report: [out/freshness-report.json](../../out/freshness-report.json) (SHA-256 `07330B52AD6BB1A16A2EC9AFC4F22EF8D127B805E295FBC4A4F4C5559917D5CB`)  
Manifest: [corpus-manifest.json](../../corpus-manifest.json)

## 1. End-to-End Pipeline

```mermaid
flowchart LR
  SBOM["CycloneDX SBOM (JSON 1.4-1.7)"] --> Extract["Component & PURL Extraction (cyclonedx-go v0.12.0)"]
  Extract --> Dedup["npm Eligibility & Deduplication"]
  Dedup --> Adapter["deps.dev Adapter + Cache/Retry/Rate-Limit"]
  Adapter --> Classify["SemVer Distance & Explicit Unknown States (blang/semver/v4)"]
  Classify --> Report["Coverage Report (JSON + CLI Summary)"]
```

## 2. Before vs. After (Package-Row Level, Synthetic Fixture)

| Package (Synthetic) | Installed | Before (SBOM Only) | After (Freshness POC) |
| :--- | :--- | :--- | :--- |
| `lodash` | `4.17.21` | Name/version/PURL only; no upstream freshness | `current` (default `4.17.21`, source `deps.dev`) |
| `lodash` | `4.17.20` | Name/version/PURL only; no upstream freshness | `patch_behind` (default `4.17.21`) |
| `express` | `4.18.0` | Name/version/PURL only; no upstream freshness | `minor_behind` (default `4.21.0`) |
| `express` | `3.21.2` | Name/version/PURL only; no upstream freshness | `major_behind` (default `4.21.0`) |
| `unknown-internal-pkg` | `1.0.0` | Name/version/PURL only; no upstream freshness | `no_record` (`404 Not Found`, 2m negative TTL) |
| `transient-error-pkg` | `1.0.0` | Name/version/PURL only; no upstream freshness | `not_evaluated` (`http 503`, not negative-cached) |
| `bad-semver` | `invalid` | Name/version/PURL only; no upstream freshness | `unsupported` (unparseable SemVer) |

## 3. Actual CLI Summary (`go run ./cmd/freshness-harness`)

```text
Input=testdata/synthetic-npm.cdx.json Format=CycloneDX/1.5 SHA256=7c4cfb1e9f470f63fdbda77b5876120bf9f31c315fbe997ddb1fc9f69531bec3
BOMComponents=8 WithPURL=8 EligibleNPM=8 Excluded=0
Mode=synthetic-fixture Occurrences=8 UniqueVersions=8 UniqueQueried=5 Requests=7 Successful=4 Retries=2 CacheHits=2 ElapsedMs=3
States: map[current:1 major_behind:1 minor_behind:2 no_record:1 not_evaluated:1 patch_behind:1 unsupported:1] (CoverageDenominator=8)
```

## 4. Claim-to-Evidence Table

| Claim | Input / Provenance | Reproduction Command | Report Field / Test | Data Mode | Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Real CycloneDX parsing | `testdata/synthetic-npm.cdx.json` (synthetic) | `go run ./cmd/freshness-harness` | `input_sha256`, `TestParseCycloneDXFile` | `synthetic-fixture` | Real SBOM requires running `scripts/fetch-real-sbom.ps1` |
| Transient errors not negative-cached | In-memory `httptest.Server` | `go test -v ./internal/freshness -run TestHTTPTransientRetryAndNoNegativeCache` | `TestHTTPTransientRetryAndNoNegativeCache` | `synthetic-fixture` | Process-local cache only |
| SemVer distance & `ahead_of_default` | In-memory `httptest.Server` | `go test -v ./internal/freshness -run TestSemverAndClassification` | `TestSemverAndClassification` | `synthetic-fixture` | Prereleases marked `unsupported` |
| Honest coverage denominator | `testdata/synthetic-npm.cdx.json` | `go run ./cmd/freshness-harness` | `metrics.total_bom_components` (`8`) | `synthetic-fixture` | npm PURLs only; #510 EOL excluded |

## 5. Organizational Value

Provides earlier visibility into version distance (`patch_behind`, `minor_behind`, `major_behind`, `ahead_of_default`) and separates missing/transiently failed lookups (`no_record`, `not_evaluated`) from healthy (`current`) results. This does not claim vulnerabilities were prevented, risk was reduced, or production API cost was saved.
