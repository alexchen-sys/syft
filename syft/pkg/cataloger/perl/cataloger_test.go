package perl

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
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
			var paths []string
			for _, l := range uri.Locations.ToSlice() {
				paths = append(paths, l.RealPath)
			}
			assert.ElementsMatch(t, []string{
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/URI-5.35/install.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/URI-5.35/MYMETA.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/auto/URI/.packlist",
				"usr/local/lib/perl5/site_perl/5.40.4/URI.pm",
			}, paths)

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

			var lwpPaths []string
			for _, l := range lwp.Locations.ToSlice() {
				lwpPaths = append(lwpPaths, l.RealPath)
			}
			assert.ElementsMatch(t, []string{
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/libwww-perl-5.836/install.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/.meta/libwww-perl-5.836/MYMETA.json",
				"usr/local/lib/perl5/site_perl/5.40.4/aarch64-linux-gnu/auto/LWP/.packlist",
				"usr/local/lib/perl5/site_perl/5.40.4/LWP.pm",
			}, lwpPaths)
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
			// a committed META.json records the last release and drifts from the working tree
			name:     "source repository checkout",
			fixture:  "testdata/source-checkout",
			expected: nil,
		},
		{
			name:     "CPAN.pm build tree",
			fixture:  "testdata/cpan-build-tree",
			expected: []string{"Encode @ 3.24 (root/.cpan/build/Encode-3.24-0/META.json)"},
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
