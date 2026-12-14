# BOMHort #509 npm Freshness POC

Standalone, reproducible proof-of-concept for [BOMHort #509](https://github.com/seebom-labs/BOMHort/issues/509) (outdated components) and the shared resolver/enrichment design around [#481](https://github.com/seebom-labs/BOMHort/issues/481) and [#489](https://github.com/seebom-labs/BOMHort/issues/489).

- **Upstream BOMHort baseline ref**: `7a462313b2eae1bd28391aec178696d855f16c17`
- **Scope**: CycloneDX JSON (`1.4`–`1.7`) -> `pkg:npm/...` PURLs -> `deps.dev` v3 `GetPackage` (`isDefault: true`) -> SemVer classification (`blang/semver/v4`).
- **Exclusions**: Does **not** implement [#510](https://github.com/seebom-labs/BOMHort/issues/510) (EOL/lifecycle feed), ClickHouse persistence, API Gateway, `cve-refresher`, Helm, or Angular UI integration.
- **Visual Evidence**: See [docs/evidence/visuals.md](docs/evidence/visuals.md) for the claim-to-evidence table, before/after package-row comparison, and CLI output capture.

## Architecture

```mermaid
flowchart LR
  SBOM["CycloneDX JSON"] --> Parser["cyclonedx-go v0.12.0"]
  Parser --> PURL["npm PURL Normalizer"]
  PURL --> Dedup["Deduplicator"]
  Dedup --> Cache["Process-Local Cache & Rate Limit/Retry"]
  Cache --> Provider["deps.dev v3 Adapter (isDefault)"]
  Provider --> SemVer["blang/semver/v4 Classifier"]
  SemVer --> Report["JSON Report + CLI Summary"]
```

## Quickstart (Windows PowerShell & Go)

```powershell
# Run deterministic offline fixture demo (default: testdata/synthetic-npm.cdx.json)
go run ./cmd/freshness-harness

# Run against a specific CycloneDX JSON file
go run ./cmd/freshness-harness -sbom testdata/synthetic-npm.cdx.json -out out/freshness-report.json

# Opt-in to live deps.dev API calls
go run ./cmd/freshness-harness -live -sbom testdata/synthetic-npm.cdx.json -out out/live-report.json

# Run unit, HTTP fixture, and CLI tests
go vet ./...
go test -v ./...
```

To fetch a real Apache-2.0 CycloneDX npm SBOM (`juice-shop-14.5.1`), run:

```powershell
.\scripts\fetch-real-sbom.ps1
```

## States & Coverage

- **Coverage denominator**: `total_bom_components` (all dependency components in `bom.Components`, including nested components, excluding `bom.Metadata.Component`).
- `current`: installed == `isDefault` version.
- `patch_behind` / `minor_behind` / `major_behind`: both are stable SemVer and `isDefault` is newer at that level.
- `ahead_of_default`: installed > `isDefault` (never mislabeled `current`).
- `no_record`: provider returned `404 Not Found` (negative-cached for `2m`).
- `unsupported`: missing PURL, non-npm PURL, missing version, prerelease, or unparseable SemVer.
- `not_evaluated`: `429`, `5xx`, timeout, canceled context, malformed JSON, or missing/multiple `isDefault` (never negative-cached).

## Verified Run Evidence (2026-12-14, Go `go1.27.4 windows/amd64`)

- `go vet ./...`: exit `0`
- `go test -v ./...`: exit `0` (`cmd/freshness-harness`: 2/2 passed; `internal/freshness`: 5/5 passed)
- `go run ./cmd/freshness-harness`: exit `0`
  - Input: `testdata/synthetic-npm.cdx.json` (`CycloneDX/1.5`, SHA-256 `7c4cfb1e9f470f63fdbda77b5876120bf9f31c315fbe997ddb1fc9f69531bec3`)
  - Output: `out/freshness-report.json` (SHA-256 `07330B52AD6BB1A16A2EC9AFC4F22EF8D127B805E295FBC4A4F4C5559917D5CB`)
  - Summary: `BOMComponents=8 WithPURL=8 EligibleNPM=8 Excluded=0`, `Mode=synthetic-fixture Occurrences=8 UniqueVersions=8 UniqueQueried=5 Requests=7 Successful=4 Retries=2 CacheHits=2`, `States: map[current:1 major_behind:1 minor_behind:2 no_record:1 not_evaluated:1 patch_behind:1 unsupported:1] (CoverageDenominator=8)`
- `go run ./cmd/freshness-harness -live -sbom testdata/real-npm-juice-shop.cdx.json -out out/real-live-report.json`: exit `0`
  - Input: `testdata/real-npm-juice-shop.cdx.json` (`CycloneDX/1.2`, Apache-2.0 from `CycloneDX/bom-examples`, SHA-256 `f1c2f23c46450eaacf9e15df80d0992a2ae298ca431d29f79d712250f5f713be`)
  - Output: `out/real-live-report.json`
  - Summary: `BOMComponents=840 WithPURL=840 EligibleNPM=840 Excluded=0`, `Mode=live Occurrences=840 UniqueVersions=840 UniqueQueried=725 Requests=725 Successful=725 Retries=0 CacheHits=114 ElapsedMs=76000`, `States: map[current:211 major_behind:452 minor_behind:100 patch_behind:75 unsupported:2] (CoverageDenominator=840)`
