package perl

import (
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParseInstallJSON(t *testing.T) {
	fixture := "testdata/install.json"

	expected := []pkg.Package{
		{
			Name:      "URI",
			Version:   "5.35",
			PURL:      "pkg:cpan/URI@5.35?author=OALDERS",
			Locations: file.NewLocationSet(file.NewLocation(fixture)),
			Language:  pkg.Perl,
			Type:      pkg.CpanPkg,
			Metadata: pkg.CpanDistributionEntry{
				Author: "OALDERS",
				Path:   "O/OA/OALDERS/URI-5.35.tar.gz",
				// the full provides map, sorted by module name, with per-module versions: a distribution
				// built with inherit_version = 0 ships modules at versions other than its own
				Modules: []pkg.CpanModule{
					{Name: "URI", Version: "5.35"},
					{Name: "URI::Escape", Version: "5.35"},
					{Name: "URI::_idna", Version: "5.35"},
				},
			},
		},
	}

	// no MYMETA.json is reachable from a single-file resolver, so the package is reported with no licenses
	// and no error
	pkgtest.TestFileParser(t, fixture, parseInstallJSON, expected, []artifact.Relationship(nil))
}

func TestParseInstallJSON_degrades(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
	}{
		{name: "unparseable json", fixture: "testdata/install-json-bad.json"},
		{
			// never fall back to splitting the containing directory name
			name:    "missing name and version",
			fixture: "testdata/install-json-no-name.json",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgtest.NewCatalogTester().
				FromFile(t, tt.fixture).
				Expects(nil, nil).
				TestParser(t, parseInstallJSON)
		})
	}
}
