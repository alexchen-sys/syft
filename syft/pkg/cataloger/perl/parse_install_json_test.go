package perl

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

// the fixture is verbatim cpanm output for CPAN-02Packages-Search, which covers the two things most
// easily got wrong at once: `name` is the module (CPAN::02Packages::Search) and must not become the
// package name, and the version is a v-string, so trimming it off `dist` is what makes the
// CPAN-02Packages-Search-v1.0.0 split unambiguous.
func TestParseInstallJSON(t *testing.T) {
	fixture := "testdata/install.json"

	expected := []pkg.Package{
		{
			Name:      "CPAN-02Packages-Search",
			Version:   "v1.0.0",
			PURL:      "pkg:cpan/CPAN-02Packages-Search@v1.0.0?author=SKAJI",
			Locations: file.NewLocationSet(file.NewLocation(fixture)),
			Language:  pkg.Perl,
			Type:      pkg.CpanPkg,
			Metadata: pkg.CpanDistributionEntry{
				Author: "SKAJI",
				Path:   "S/SK/SKAJI/CPAN-02Packages-Search-v1.0.0.tar.gz",
				// the full provides map, sorted by module name, with per-module versions: a distribution
				// built with inherit_version = 0 ships modules at versions other than its own
				Modules: []pkg.CpanModule{
					{Name: "CPAN::02Packages::Search", Version: "v1.0.0"},
				},
			},
		},
	}

	// no MYMETA.json is reachable from a single-file resolver, so the package is reported with no licenses
	// and no error
	pkgtest.TestFileParser(t, fixture, parseInstallJSON, expected, []artifact.Relationship(nil))
}

// libwww-perl is the canonical name mismatch: `name` is LWP while the distribution every advisory and
// index is filed against is libwww-perl. Reporting LWP here is the bug this guards.
func TestParseInstallJSON_distributionNameNotModuleName(t *testing.T) {
	fixture := "testdata/install-json-module-name.json"

	f, err := os.Open(fixture)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })

	pkgs, _, err := parseInstallJSON(
		context.Background(), nil, nil,
		file.NewLocationReadCloser(file.NewLocation(fixture), f),
	)
	require.NoError(t, err)
	require.Len(t, pkgs, 1)

	assert.Equal(t, "libwww-perl", pkgs[0].Name, "the package name must be the distribution, not the LWP module")
	assert.Equal(t, "5.836", pkgs[0].Version)
	assert.Equal(t, "pkg:cpan/libwww-perl@5.836?author=GAAS", pkgs[0].PURL)

	// the module name is not lost, it belongs in the provides map
	modules := pkgs[0].Metadata.(pkg.CpanDistributionEntry).Modules
	assert.Contains(t, providedModules(pkgs[0]), "LWP")
	assert.Len(t, modules, 71, "the provides map is carried in full")
}

// TestInstallJSON_cpmFormatting records what was actually measured about cpm versus cpanm, since the
// question of whether cpm needs its own fixture kept coming up.
//
// Method: `carton install` (which shells out to cpanm) and `cpm install --no-test -L` were both run
// against Try::Tiny@0.32 in one perl:5.40-slim container, and the two install.json files each wrote are
// committed here verbatim.
//
// Finding: they are NOT byte-identical. cpanm writes compact JSON with no trailing newline; cpm writes
// canonical JSON, indented three spaces with spaces around the colons and a trailing newline. The record
// itself is identical: same key set, same values, including `dist` carrying the version suffix, which is
// worth stating because both installers were pinned to the same distribution and version so the values
// are directly comparable.
//
// So one fixture does not cover both at the byte level, and both are committed. Anything that reads these
// files by decoding JSON is unaffected by the difference; anything that pattern matches the bytes is not.
func TestInstallJSON_cpmFormatting(t *testing.T) {
	const (
		cpanmWritten = "testdata/carton-app/app/local/lib/perl5/aarch64-linux-gnu/.meta/Try-Tiny-0.32/install.json"
		cpmWritten   = "testdata/cpm-local-lib/srv/api/local/lib/perl5/aarch64-linux-gnu/.meta/Try-Tiny-0.32/install.json"
	)

	cpanmBytes, err := os.ReadFile(cpanmWritten)
	require.NoError(t, err)
	cpmBytes, err := os.ReadFile(cpmWritten)
	require.NoError(t, err)

	assert.NotEqual(t, string(cpanmBytes), string(cpmBytes), "if these ever match, the formatting finding above is stale")
	assert.NotContains(t, string(cpanmBytes), "\n", "cpanm writes a single compact line")
	assert.Contains(t, string(cpmBytes), "\"dist\" : ", "cpm writes canonical JSON, with spaces around the colons")

	var fromCpanm, fromCpm installJSON
	require.NoError(t, json.Unmarshal(cpanmBytes, &fromCpanm))
	require.NoError(t, json.Unmarshal(cpmBytes, &fromCpm))

	assert.Equal(t, fromCpanm, fromCpm, "the decoded records must agree, which is why one parser handles both")
	assert.Equal(t, "Try-Tiny-0.32", fromCpm.Dist, "cpm does carry the version suffix on dist")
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
