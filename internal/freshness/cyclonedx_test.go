package freshness

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseNPMPURL(t *testing.T) {
	cases := []struct {
		purl     string
		fallback string
		wantOK   bool
		wantName string
		wantVer  string
		wantWhy  string
	}{
		{"pkg:npm/lodash@4.17.21", "", true, "lodash", "4.17.21", ""},
		{"pkg:npm/%40babel/core@7.25.0", "", true, "@babel/core", "7.25.0", ""},
		{"pkg:npm/%40babel%2Fcore@7.25.0?vcs_url=git+https://example.com#sub", "", true, "@babel/core", "7.25.0", ""},
		{"pkg:npm/express", "4.18.0", true, "express", "4.18.0", ""},
		{"pkg:npm/express", "", false, "", "", "missing_version"},
		{"pkg:golang/github.com/gin-gonic/gin@v1.9.1", "", false, "", "", "non_npm_purl"},
	}

	for _, tc := range cases {
		got, why, ok := parseNPMPURL(tc.purl, tc.fallback)
		if ok != tc.wantOK {
			t.Fatalf("parseNPMPURL(%q) ok=%v, want %v (why=%s)", tc.purl, ok, tc.wantOK, why)
		}
		if ok {
			if got.Name != tc.wantName || got.Version != tc.wantVer {
				t.Fatalf("parseNPMPURL(%q) = %+v, want %s@%s", tc.purl, got, tc.wantName, tc.wantVer)
			}
		} else if why != tc.wantWhy {
			t.Fatalf("parseNPMPURL(%q) reason=%q, want %q", tc.purl, why, tc.wantWhy)
		}
	}
}

func TestParseCycloneDXFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.cdx.json")
	content := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": {
      "type": "application",
      "name": "first-party-app",
      "version": "1.0.0",
      "purl": "pkg:npm/first-party-app@1.0.0"
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "ref-lodash",
      "name": "lodash",
      "version": "4.17.21",
      "purl": "pkg:npm/lodash@4.17.21",
      "components": [
        {
          "type": "library",
          "bom-ref": "ref-nested",
          "name": "@babel/core",
          "version": "7.25.0",
          "purl": "pkg:npm/%40babel%2Fcore@7.25.0"
        }
      ]
    },
    {
      "type": "library",
      "name": "no-purl-lib",
      "version": "1.0.0"
    },
    {
      "type": "library",
      "name": "go-lib",
      "version": "1.2.3",
      "purl": "pkg:golang/example.com/lib@v1.2.3"
    }
  ]
}`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	sum, err := ParseCycloneDXFile(path)
	if err != nil {
		t.Fatalf("ParseCycloneDXFile error: %v", err)
	}
	if sum.TotalComponents != 4 {
		t.Fatalf("TotalComponents=%d, want 4 (metadata.component excluded)", sum.TotalComponents)
	}
	if sum.WithPURL != 3 {
		t.Fatalf("WithPURL=%d, want 3", sum.WithPURL)
	}
	if sum.EligibleNPM != 2 {
		t.Fatalf("EligibleNPM=%d, want 2", sum.EligibleNPM)
	}
	if len(sum.ExcludedComponents) != 2 {
		t.Fatalf("ExcludedComponents=%d, want 2", len(sum.ExcludedComponents))
	}
}

func TestParseCycloneDXFileErrors(t *testing.T) {
	dir := t.TempDir()

	badJSON := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badJSON, []byte(`{not json`), 0644)
	if _, err := ParseCycloneDXFile(badJSON); err == nil {
		t.Fatal("expected error for malformed JSON")
	}

	spdx := filepath.Join(dir, "spdx.json")
	_ = os.WriteFile(spdx, []byte(`{"bomFormat":"SPDX","specVersion":"2.3"}`), 0644)
	if _, err := ParseCycloneDXFile(spdx); err == nil {
		t.Fatal("expected error for non-CycloneDX bomFormat")
	}

	oldSpec := filepath.Join(dir, "old.json")
	_ = os.WriteFile(oldSpec, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.2"}`), 0644)
	if _, err := ParseCycloneDXFile(oldSpec); err == nil {
		t.Fatal("expected error for unsupported specVersion 1.2")
	}
}
