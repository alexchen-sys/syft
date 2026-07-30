package perl

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"
)

func TestCpanInstalledCataloger(t *testing.T) {
	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata/installed-tree").
		ExpectsPackageStrings([]string{
			// name and version come from install.json fields, never from splitting the .meta directory name,
			// and the v prefix survives
			"CPAN-02Packages-Search @ v1.0.0 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/CPAN-02Packages-Search-v1.0.0/install.json)",
			// a packlist whose main .pm is missing still yields a visible package, with an empty version
			"IO-Socket-SSL @  (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/auto/IO/Socket/SSL/.packlist)",
			"MIME-Base32 @ 1.303 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/MIME-Base32-1.303/install.json)",
			// CPAN.pm writes no .meta: the name comes from the auto/ path and the version from Text/CSV.pm
			"Text-CSV @ 2.06 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/auto/Text/CSV/.packlist)",
			// URI has both an install.json and a .packlist and is reported once
			"URI @ 5.35 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/URI-5.35/install.json)",
			// libwww-perl is reported under its distribution name even though install.json's `name` field
			// says LWP and its packlist lives at auto/LWP/. There is deliberately no LWP package here:
			// reporting one is the bug this fixture exists to catch.
			"libwww-perl @ 5.836 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/libwww-perl-5.836/install.json)",
			// note: no package for /usr/local/lib/perl5/site_perl/5.40.4/LWP.pm, which is a bare module with
			// a $VERSION and no distribution-level evidence, and none for the core perl packlist, which has
			// no auto/ segment
		}).
		ExpectsRelationshipStrings([]string{
			// URI's MYMETA.json requires the module MIME::Base32, which resolves through MIME-Base32's
			// provides map. Carp, perl, and the rest are not cataloged distributions, so they produce nothing.
			"MIME-Base32 @ 1.303 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/MIME-Base32-1.303/install.json) [dependency-of] URI @ 5.35 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/URI-5.35/install.json)",
			// libwww-perl's own MYMETA.json requires URI, which resolves the same way
			"URI @ 5.35 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/URI-5.35/install.json) [dependency-of] libwww-perl @ 5.836 (usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/libwww-perl-5.836/install.json)",
		}).
		TestCataloger(t, NewCpanInstalledCataloger())
}

func TestCpanInstalledCataloger_licensesAndEvidence(t *testing.T) {
	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata/installed-tree").
		ExpectsAssertion(func(t *testing.T, pkgs []pkg.Package, _ []artifact.Relationship) {
			byName := make(map[string]pkg.Package)
			for _, p := range pkgs {
				byName[p.Name] = p
			}

			uri := byName["URI"]
			require.NotEmpty(t, uri.Name)
			assert.Equal(t, "pkg:cpan/URI@5.35?author=OALDERS", uri.PURL)
			assert.Equal(t, pkg.Perl, uri.Language)
			assert.Equal(t, pkg.CpanPkg, uri.Type)

			// licenses come from the MYMETA.json beside install.json, and are not duplicated into metadata
			require.Len(t, uri.Licenses.ToSlice(), 1)
			assert.Equal(t, "perl_5", uri.Licenses.ToSlice()[0].Value)

			// install.json, its sibling MYMETA.json, the packlist, and the main .pm are all evidence
			assert.ElementsMatch(t, []string{
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/URI-5.35/install.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/URI-5.35/MYMETA.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/auto/URI/.packlist",
				"usr/local/lib/perl5/site_perl/5.40.4/URI.pm",
			}, realPaths(uri))

			// a packlist-derived package carries no author, so the purl gets no qualifier
			assert.Equal(t, "pkg:cpan/Text-CSV@2.06", byName["Text-CSV"].PURL)

			// libwww-perl's packlist is auto/LWP/.packlist, so it shares no (name, version) key with the
			// distribution and is paired through the provides module map instead. Its main .pm must be the
			// top-level LWP.pm at 5.836, not the Bundle/LWP.pm at 5.835 that the packlist also lists first.
			assert.NotContains(t, byName, "LWP", "the module-named packlist must not become its own package")

			lwp := byName["libwww-perl"]
			require.NotEmpty(t, lwp.Name)
			assert.Equal(t, "5.836", lwp.Version)
			assert.Equal(t, "pkg:cpan/libwww-perl@5.836?author=GAAS", lwp.PURL)

			assert.ElementsMatch(t, []string{
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/libwww-perl-5.836/install.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/libwww-perl-5.836/MYMETA.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/auto/LWP/.packlist",
				"usr/local/lib/perl5/site_perl/5.40.4/LWP.pm",
			}, realPaths(lwp))
		}).
		TestCataloger(t, NewCpanInstalledCataloger())
}

// TestCpanInstalledCataloger_localLibTrees exercises the two installers that put the same .meta tree
// under an arbitrary root rather than under /usr, which is the whole reason the globs are unanchored.
// Both fixtures are genuine output of `carton install` and `cpm install -L` inside perl:5.40-slim; the
// install.json and .packlist files are byte-for-byte as written, and only the .pm and MYMETA.json are
// trimmed to the fields that are read.
//
// The two fixtures are separate scans on purpose: both installers resolved Try-Tiny at 0.32, so in one
// tree they would collapse to a single package and neither glob match could be attributed.
func TestCpanInstalledCataloger_localLibTrees(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		expected []string
	}{
		{
			// carton install writes local/lib/perl5 next to the cpanfile. The cpanfile and
			// cpanfile.snapshot beside it are deliberately in the fixture and deliberately unparsed:
			// a carton application is covered through the .meta tree, not through its lockfile.
			name:     "carton application tree",
			fixture:  "testdata/carton-app",
			expected: []string{"Try-Tiny @ 0.32 (app/local/lib/perl5/aarch64-linux-gnu/.meta/Try-Tiny-0.32/install.json)"},
		},
		{
			// cpm writes the same records, so one distribution installed by cpm is reported the same
			// way as one installed by cpanm or carton. See TestInstallJSON_cpmFormatting for what
			// actually differs between them.
			name:     "cpm local-lib tree",
			fixture:  "testdata/cpm-local-lib",
			expected: []string{"Try-Tiny @ 0.32 (srv/api/local/lib/perl5/aarch64-linux-gnu/.meta/Try-Tiny-0.32/install.json)"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgtest.NewCatalogTester().
				FromDirectory(t, tt.fixture).
				ExpectsPackageStrings(tt.expected).
				TestCataloger(t, NewCpanInstalledCataloger())
		})
	}
}

func TestCpanInstalledCataloger_cartonEvidence(t *testing.T) {
	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata/carton-app").
		ExpectsAssertion(func(t *testing.T, pkgs []pkg.Package, _ []artifact.Relationship) {
			require.Len(t, pkgs, 1)
			p := pkgs[0]

			// the module name is Try::Tiny and the distribution is Try-Tiny, so this fixture is also a
			// regression guard on reporting the distribution rather than install.json's `name` field
			assert.Equal(t, "Try-Tiny", p.Name)
			assert.Equal(t, "pkg:cpan/Try-Tiny@0.32?author=ETHER", p.PURL)
			require.Len(t, p.Licenses.ToSlice(), 1)
			assert.Equal(t, "mit", p.Licenses.ToSlice()[0].Value)

			// the app-local .pm is the evidence, not the site_perl copy that carton's packlist also
			// lists: both are in the fixture because carton's real packlist names both, and the
			// shallower app-local path is the one that belongs to this install
			assert.ElementsMatch(t, []string{
				"app/local/lib/perl5/aarch64-linux-gnu/.meta/Try-Tiny-0.32/install.json",
				"app/local/lib/perl5/aarch64-linux-gnu/.meta/Try-Tiny-0.32/MYMETA.json",
				"app/local/lib/perl5/aarch64-linux-gnu/auto/Try/Tiny/.packlist",
				"app/local/lib/perl5/Try/Tiny.pm",
			}, realPaths(p))
		}).
		TestCataloger(t, NewCpanInstalledCataloger())
}

func TestCpanMetaCataloger(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		expected []string
	}{
		{
			name:     "unpacked release tarball",
			fixture:  "testdata/unpacked-release",
			expected: []string{"Encode @ 3.24 (META.json)"},
		},
		{
			// a committed META.json records the last release and drifts from the working tree. The
			// fixture carries both a dist.ini and no MANIFEST, so either guard alone would reject it;
			// the case below is what tells them apart.
			name:     "source repository checkout",
			fixture:  "testdata/source-checkout",
			expected: nil,
		},
		{
			name:     "CPAN.pm build tree",
			fixture:  "testdata/cpan-build-tree",
			expected: []string{"Encode @ 3.24 (root/.cpan/build/Encode-3.24-0/META.json)"},
		},
		{
			// KNOWN GAP, and this fixture asserts the gap rather than the desired behavior.
			//
			// This is a genuine Try-Tiny 0.32 release tarball as CPAN.pm unpacked it. Dist::Zilla
			// ships dist.ini inside the tarball it builds (it is line 11 of the MANIFEST here), so
			// the dist.ini exclusion rejects a real unpacked distribution. Measured over the nine
			// tarballs CPAN.pm unpacked while installing Try::Tiny, Text::CSV, MIME::Base32, and URI
			// with their dependencies, four ship a dist.ini: Try-Tiny, Test-Fatal, Test-Warnings,
			// and URI. URI carries CPANSA advisories, so missing it is not academic.
			//
			// The sibling MANIFEST check is what actually separates a release from a source
			// checkout, since a dzil source tree has no MANIFEST (it is generated at build time),
			// which is exactly what the source-checkout fixture above looks like. That makes the
			// dist.ini arm look redundant and net-harmful, but dropping it changes what gets
			// cataloged, so it is pinned here rather than changed quietly: this test fails the
			// moment someone fixes the guard.
			name:     "Dist::Zilla release tarball is rejected",
			fixture:  "testdata/dzil-release-tarball",
			expected: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgtest.NewCatalogTester().
				FromDirectory(t, tt.fixture).
				ExpectsPackageStrings(tt.expected).
				TestCataloger(t, NewCpanMetaCataloger())
		})
	}
}

// TestCpanCatalogers_buildTreeAlongsideInstalledCopy asserts what actually happens when a CPAN.pm build
// leftover and the installed copy of the same distribution and version are both present, which is the
// ordinary state of any image that installed with CPAN.pm and did not clean ~/.cpan afterwards.
//
// The intuitive expectation is one package carrying both locations as evidence. That cannot hold, and
// this test pins the real behavior at two packages rather than asserting the intuition and failing.
//
// Why: the two packages come from two different catalogers, so nothing inside either cataloger can pair
// them. mergeDistributions only ever sees one cataloger's output. The only cross-cataloger merge syft
// has is pkg.Collection.add, at syft/pkg/collection.go:119, which merges on artifact.ID equality alone.
// artifact.ID is a structural hash of the whole Package (syft/pkg/package.go:58, via
// artifact.IDByHash), and Locations is a hashed field: the `hash:"ignore"` tags at
// syft/pkg/package.go:30-51 exempt FoundBy, Language, CPEs, and PURL, but not Locations, Licenses, or
// Metadata. Two packages whose locations differ therefore cannot have the same ID, and two packages
// found at the same location are the same evidence and not this case at all. So "same identity, merged
// locations" is unreachable by construction, for any pair of catalogers, not just these two.
//
// The fixture is genuine: `cpan -i Text::CSV` inside perl:5.40-slim, keeping the build tree CPAN.pm left
// at /root/.cpan/build/Text-CSV-2.06-0/ and the installed packlist it wrote. Text-CSV is deliberately
// chosen over the dzil-authored distributions because its release tarball ships no dist.ini, so the
// build tree is actually cataloged (see the known gap in TestCpanMetaCataloger).
func TestCpanCatalogers_buildTreeAlongsideInstalledCopy(t *testing.T) {
	src, err := directorysource.NewFromPath("testdata/cpanpm-build-and-installed")
	require.NoError(t, err)
	resolver, err := src.FileResolver(source.AllLayersScope)
	require.NoError(t, err)

	// pkg.Collection is what the real cataloging pipeline aggregates into, so this is the merge that
	// production actually gets, not an approximation of it
	collection := pkg.NewCollection()
	for _, cataloger := range []pkg.Cataloger{NewCpanInstalledCataloger(), NewCpanMetaCataloger()} {
		pkgs, _, err := cataloger.Catalog(pkgtest.Context(t), resolver)
		require.NoError(t, err)
		collection.Add(pkgs...)
	}

	found := collection.Sorted()
	require.Len(t, found, 2, "the merge does not happen; see the comment above for why it cannot")

	byFoundBy := make(map[string]pkg.Package)
	for _, p := range found {
		assert.Equal(t, "Text-CSV", p.Name)
		assert.Equal(t, "2.06", p.Version)
		assert.Equal(t, "pkg:cpan/Text-CSV@2.06", p.PURL)
		byFoundBy[p.FoundBy] = p
	}

	installed := byFoundBy["perl-cpan-installed-cataloger"]
	unpacked := byFoundBy["perl-cpan-meta-cataloger"]
	require.NotEmpty(t, installed.Name)
	require.NotEmpty(t, unpacked.Name)

	assert.ElementsMatch(t, []string{
		"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/auto/Text/CSV/.packlist",
		"usr/local/lib/perl5/site_perl/5.40.4/Text/CSV.pm",
	}, realPaths(installed))
	assert.ElementsMatch(t, []string{
		"root/.cpan/build/Text-CSV-2.06-0/META.json",
	}, realPaths(unpacked))

	// Locations and Licenses are the whole of the difference here. Text-CSV's META.json declares no
	// `provides`, so both packages carry an identical zero-value CpanDistributionEntry, and every other
	// differing field (FoundBy, PURL, CPEs) is `hash:"ignore"`. Overwriting just those two hashed fields
	// makes the IDs equal, which is the direct demonstration of what keeps the two packages apart.
	require.NotEqual(t, installed.ID(), unpacked.ID())
	assert.Equal(t, installed.Metadata, unpacked.Metadata, "metadata is identical, so it is not what blocks the merge")
	assert.Empty(t, installed.Licenses.ToSlice(), "a packlist carries no license")
	assert.Equal(t, "perl_5", unpacked.Licenses.ToSlice()[0].Value, "META.json does, so Licenses differs too")

	relocated := unpacked
	relocated.Locations = installed.Locations
	relocated.Licenses = installed.Licenses
	relocated.SetID()
	assert.Equal(t, installed.ID(), relocated.ID(), "with the hashed fields equalized the IDs match, and only then")
}

func realPaths(p pkg.Package) []string {
	var paths []string
	for _, l := range p.Locations.ToSlice() {
		paths = append(paths, l.RealPath)
	}
	return paths
}
