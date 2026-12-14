package freshness

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

// ExcludedComponent records a BOM component that was not eligible for npm freshness evaluation.
type ExcludedComponent struct {
	Location string `json:"location"`
	BOMRef   string `json:"bom_ref,omitempty"`
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	PURL     string `json:"purl,omitempty"`
	Reason   string `json:"reason"`
}

// CycloneDXSummary records what was extracted from a CycloneDX JSON SBOM.
type CycloneDXSummary struct {
	Format             string
	SpecVersion        string
	InputSHA256        string
	TotalComponents    int
	WithPURL           int
	EligibleNPM        int
	Packages           []PackageRef
	ExcludedComponents []ExcludedComponent
}

var supportedSpecVersions = map[string]bool{
	"1.2": true,
	"1.3": true,
	"1.4": true,
	"1.5": true,
	"1.6": true,
	"1.7": true,
}

// ParseCycloneDXFile reads a CycloneDX JSON file and extracts eligible npm PackageRefs.
// First-party bom.Metadata.Component is excluded from dependency evaluation.
func ParseCycloneDXFile(path string) (CycloneDXSummary, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return CycloneDXSummary{}, fmt.Errorf("read sbom %s: %w", path, err)
	}
	sum := sha256.Sum256(data)

	var header struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
	}
	if err := json.Unmarshal(data, &header); err != nil {
		return CycloneDXSummary{}, fmt.Errorf("parse cyclonedx json: %w", err)
	}
	if !strings.EqualFold(header.BOMFormat, "CycloneDX") {
		return CycloneDXSummary{}, fmt.Errorf("unsupported bomFormat %q (expected CycloneDX)", header.BOMFormat)
	}
	if !supportedSpecVersions[header.SpecVersion] {
		return CycloneDXSummary{}, fmt.Errorf("unsupported CycloneDX specVersion %q (supported: 1.2, 1.3, 1.4, 1.5, 1.6, 1.7)", header.SpecVersion)
	}

	bom := new(cdx.BOM)
	decoder := cdx.NewBOMDecoder(bytes.NewReader(data), cdx.BOMFileFormatJSON)
	if err := decoder.Decode(bom); err != nil {
		return CycloneDXSummary{}, fmt.Errorf("decode cyclonedx bom: %w", err)
	}

	out := CycloneDXSummary{
		Format:      header.BOMFormat,
		SpecVersion: header.SpecVersion,
		InputSHA256: hex.EncodeToString(sum[:]),
	}

	if bom.Components != nil {
		walkComponents(*bom.Components, "components", &out)
	}
	return out, nil
}

func walkComponents(comps []cdx.Component, prefix string, out *CycloneDXSummary) {
	for i, c := range comps {
		loc := fmt.Sprintf("%s[%d]", prefix, i)
		out.TotalComponents++
		if c.PackageURL != "" {
			out.WithPURL++
		}

		if c.PackageURL == "" {
			out.ExcludedComponents = append(out.ExcludedComponents, ExcludedComponent{
				Location: loc,
				BOMRef:   c.BOMRef,
				Name:     c.Name,
				Version:  c.Version,
				Reason:   "missing_purl",
			})
		} else if pkg, reason, ok := parseNPMPURL(c.PackageURL, c.Version); ok {
			pkg.BOMRef = c.BOMRef
			pkg.Location = loc
			out.EligibleNPM++
			out.Packages = append(out.Packages, pkg)
		} else {
			out.ExcludedComponents = append(out.ExcludedComponents, ExcludedComponent{
				Location: loc,
				BOMRef:   c.BOMRef,
				Name:     c.Name,
				Version:  c.Version,
				PURL:     c.PackageURL,
				Reason:   reason,
			})
		}

		if c.Components != nil && len(*c.Components) > 0 {
			walkComponents(*c.Components, loc+".components", out)
		}
	}
}

func parseNPMPURL(purl, fallbackVersion string) (PackageRef, string, bool) {
	if !strings.HasPrefix(purl, "pkg:npm/") {
		return PackageRef{}, "non_npm_purl", false
	}
	rest := strings.TrimPrefix(purl, "pkg:npm/")
	if idx := strings.IndexAny(rest, "?#"); idx >= 0 {
		rest = rest[:idx]
	}
	namePart := rest
	ver := fallbackVersion
	if at := strings.LastIndex(rest, "@"); at > 0 {
		namePart = rest[:at]
		ver = rest[at+1:]
	}
	if decoded, err := url.PathUnescape(namePart); err == nil {
		namePart = decoded
	}
	if namePart == "" {
		return PackageRef{}, "empty_npm_name", false
	}
	if ver == "" {
		return PackageRef{}, "missing_version", false
	}
	return PackageRef{Ecosystem: "npm", Name: namePart, Version: ver}, "", true
}
