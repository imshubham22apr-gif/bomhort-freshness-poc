# Design Note: BOMHort #509 npm Freshness POC

Date: 2026-12-14
Upstream BOMHort baseline ref: `7a462313b2eae1bd28391aec178696d855f16c17` (local `BOMHort` checkout at `f9e2bfd11aa44bd202e98736c879495cb4ccc9d0`)

## 1. End-to-End Flow

`CycloneDX JSON file` -> `CycloneDX Parser (cyclonedx-go v0.12.0)` -> `Occurrence Extractor & PURL Normalizer` -> `Deduplicated Lookup Planner` -> `Enrichment Provider (deps.dev v3)` + `Process-Local Cache / Rate Limiter / Bounded Retry` -> `SemVer Classifier (blang/semver/v4 v4.0.0)` -> `JSON Report + CLI Summary`

1. **SBOM Parser**: Reads a CycloneDX JSON file using `github.com/CycloneDX/cyclonedx-go v0.12.0`, validates `bomFormat == "CycloneDX"` and `specVersion` (1.4, 1.5, 1.6, 1.7), computes the input SHA-256, and recursively walks `bom.Components` (and nested `components`). `bom.Metadata.Component` (the first-party subject) is excluded from dependency evaluation.
2. **PURL Normalization**: Extracts `pkg:npm/...` PURLs, unescapes scoped package names (e.g., `@babel/core`), and records each occurrence's `name`, `version`, `purl`, `bom-ref`, and `occurrence_index`. Non-npm PURLs, missing PURLs, and missing versions are retained in `excluded_components` with explicit reasons and counted in coverage denominators.
3. **Deduplication**: Repeated `(ecosystem, name, version)` occurrences are deduplicated for classification, while preserving `total_occurrences` and `occurrence_count` / `locations` in the report. Package-level metadata lookups are keyed by `(ecosystem, name)` so different installed versions of the same package share one provider lookup.
4. **Provider, Cache, Rate Limit, Retry**:
   - **Provider interface**: `PackageMetadataProvider` returns a normalized `EnrichmentFact` (`source_name`, `source_url`, `fetched_at`, `source_status`, `default_version`).
   - **deps.dev v3**: Calls `GET /v3/systems/npm/packages/{escapedName}` and selects the version with `isDefault: true` (never falling back to list ordering).
   - **Cache**: Process-local in-memory cache with injectable clock:
     - Positive TTL: `15m` for `200 OK` with valid `isDefault`.
     - Negative TTL: `2m` for definitive `404 Not Found` (`no_record`).
     - **Never cached**: `429`, `5xx`, timeouts, DNS/TLS errors, canceled contexts, malformed JSON, missing/multiple `isDefault` (`not_evaluated`).
   - **Rate limit & Retry**: Bounded token-bucket / interval limiter + bounded retries (max 2 retries) on `429` and `5xx` with `Retry-After` support and injectable sleeper for fast deterministic tests.
   - **Offline / Fixture mode**: Default mode uses an in-process `httptest.Server` fixture (`mode: "synthetic-fixture"`). Live `https://api.deps.dev` requires explicit `-live`.
5. **Version Classifier (`blang/semver/v4 v4.0.0`)**:
   - Strips a single leading `v` if present.
   - Build metadata (`+...`) is ignored for precedence per SemVer 2.0.0.
   - Prerelease versions (`-...`): if either installed or default version is a prerelease, we do not classify as `patch_behind`/`minor_behind`/`major_behind`; instead we classify `unsupported` (unless exact equal precedence, which is `current`, or installed > default, which is `ahead_of_default`? Policy: prereleases are marked `unsupported` with reason `"prerelease version outside stable comparison policy"` so we never guess).
   - Stable `major.minor.patch` comparison:
     - `current`: installed == default
     - `patch_behind`: default.Major == installed.Major && default.Minor == installed.Minor && default.Patch > installed.Patch
     - `minor_behind`: default.Major == installed.Major && default.Minor > installed.Minor
     - `major_behind`: default.Major > installed.Major
     - `ahead_of_default`: installed > default

## 2. States & Coverage Denominators

- `total_bom_components`: All dependency components extracted from `bom.Components` (including nested components, excluding `bom.Metadata.Component`).
- `with_purl`: Components that have a non-empty `purl`.
- `eligible_npm`: Components with a `pkg:npm/...` PURL and a non-empty version.
- `unique_package_versions`: Deduplicated `(npm, name, version)` tuples evaluated.
- `unique_packages_queried`: Deduplicated `(npm, name)` package identities.
- `coverage_denominator`: `total_bom_components` (all dependency components in the BOM, not just successful responses).

## 3. Scope Exclusions

- **#510 (EOL / lifecycle)**: Excluded; requires a separate product/release-cycle feed (e.g., endoflife.date).
- **Full BOMHort integration**: No ClickHouse persistence, API Gateway, `cve-refresher`, Helm, or Angular UI integration. Cache is process-local only.
