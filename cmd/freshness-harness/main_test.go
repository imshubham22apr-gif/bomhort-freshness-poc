package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/imshubham22apr-gif/bomhort-freshness-poc/internal/freshness"
)

func TestCLISyntheticSBOM(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"-sbom", filepath.Join("..", "..", "testdata", "synthetic-npm.cdx.json"), "-out", outPath}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exited %d, stderr=%s", code, stderr.String())
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var rep freshness.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatalf("unmarshal report: %v", err)
	}
	if rep.Mode != "synthetic-fixture" {
		t.Fatalf("mode=%q, want synthetic-fixture", rep.Mode)
	}
	if rep.Metrics.TotalBOMComponents == 0 || rep.InputSHA256 == "" {
		t.Fatalf("missing BOM metrics or InputSHA256: %+v", rep.Metrics)
	}
}

func TestCLIInvalidSBOMExitsNonzero(t *testing.T) {
	badPath := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badPath, []byte(`{"bomFormat":"SPDX"}`), 0644)
	var stdout, stderr bytes.Buffer
	code := run([]string{"-sbom", badPath}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("expected nonzero exit code for unsupported SBOM")
	}
	if stderr.Len() == 0 {
		t.Fatal("expected error message on stderr")
	}
}
