package perl

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

func Test_mergeDistributions(t *testing.T) {
	fromInstallJSON := newCpanPackage("URI", "5.35",
		pkg.CpanDistributionEntry{
			Author:  "OALDERS",
			Path:    "O/OA/OALDERS/URI-5.35.tar.gz",
			Modules: []pkg.CpanModule{{Name: "URI", Version: "5.35"}},
		},
		[]pkg.License{pkg.NewLicenseWithContext(context.Background(), "perl_5")},
		file.NewLocation("/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/.meta/URI-5.35/install.json"),
	)

	fromPacklist := newCpanPackage("URI", "5.35", pkg.CpanDistributionEntry{}, nil,
		file.NewLocation("/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/auto/URI/.packlist"),
	)

	otherVersion := newCpanPackage("URI", "5.34", pkg.CpanDistributionEntry{}, nil,
		file.NewLocation("/opt/lib/perl5/x86_64-linux/auto/URI/.packlist"),
	)

	// the packlist arriving first must not change which package wins
	for _, order := range [][]pkg.Package{
		{fromInstallJSON, fromPacklist, otherVersion},
		{fromPacklist, fromInstallJSON, otherVersion},
	} {
		merged, _, err := mergeDistributions(order, nil, nil)
		require.NoError(t, err)
		require.Len(t, merged, 2)

		uri := merged[0]
		assert.Equal(t, "5.35", uri.Version)
		assert.Equal(t, "pkg:cpan/URI@5.35?author=OALDERS", uri.PURL)
		assert.Equal(t, "OALDERS", uri.Metadata.(pkg.CpanDistributionEntry).Author)
		assert.Len(t, uri.Licenses.ToSlice(), 1)
		assert.Len(t, uri.Locations.ToSlice(), 2, "the packlist should be kept as additional evidence")

		// a different version of the same distribution is a different package
		assert.Equal(t, "5.34", merged[1].Version)
	}
}
