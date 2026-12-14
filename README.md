# POC 2 — BOMHort Dependency Freshness Slice & Coverage Study (#509)

## Purpose
Demonstrate a bounded `#509` freshness signal (`current`, `patch_behind`, `minor_behind`, `major_behind`, `no_record`, `unsupported`, `not_evaluated`) for `npm` via `deps.dev`, with deterministic HTTP fixtures by default and opt-in `-live` mode.

## Pinned Ref
- `seebom-labs/BOMHort`: `7a462313b2eae1bd28391aec178696d855f16c17`

## Demo & Test Commands
From `BOMHort/backend/`:
```powershell
go test -count=1 ./internal/freshness/... ./internal/depsdev/...
go run ./cmd/freshness-harness -out ../poc-freshness/freshness-report.json
```

## Limits
- Scoped to `npm` and `#509` latest-version/distance; `#510` EOL is out of scope.
- Default mode uses `httptest.Server` fixtures; live network calls require `-live`.
