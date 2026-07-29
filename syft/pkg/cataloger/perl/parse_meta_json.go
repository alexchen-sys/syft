package perl

import (
	"context"
	"path"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// parseReleaseMetaJSON catalogs the single distribution described by a META.json at the root of an
// unpacked CPAN distribution: a release tarball, a vendored distribution tree, or a CPAN.pm build tree
// under ~/.cpan/build/<Dist>-<Version>/.
func parseReleaseMetaJSON(ctx context.Context, resolver file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	if !isUnpackedRelease(resolver, reader.Location) {
		return nil, nil, nil
	}

	m, err := decodeMeta(resolver, reader.Location)
	if err != nil {
		log.WithFields("path", reader.Path(), "error", err).Debug("unable to parse CPAN META.json")
		return nil, nil, nil
	}

	if m.Name == "" || m.Version == "" {
		log.WithFields("path", reader.Path()).Debug("CPAN META.json is missing a name or version")
		return nil, nil, nil
	}

	location := reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)
	licenses := pkg.NewLicensesFromLocationWithContext(ctx, reader.Location, m.License...)
	md := pkg.CpanDistributionEntry{Modules: modulesFromProvides(m.Provides)}

	return []pkg.Package{newCpanPackage(m.Name, string(m.Version), md, licenses, location)}, nil, nil
}

// isUnpackedRelease decides whether a META.json describes an unpacked distribution or a source
// repository. A committed META.json records the last release and drifts from the working tree
// (libwww-perl carries 6.83 in META.json and 6.84 in lib/LWP.pm on the same commit), so it must not be
// trusted for version. A sibling MANIFEST is what release tarballs and build trees have and source
// checkouts generally do not; a dist.ini means the tree is authored by Dist::Zilla, not released by it.
func isUnpackedRelease(resolver file.Resolver, metaLocation file.Location) bool {
	dir := path.Dir(metaLocation.Path())

	if _, ok := findFile(resolver, path.Join(dir, "dist.ini")); ok {
		return false
	}

	_, ok := findFile(resolver, path.Join(dir, "MANIFEST"))

	return ok
}
