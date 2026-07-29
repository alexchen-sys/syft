// Package perl provides Cataloger implementations relating to CPAN distributions within the Perl
// language ecosystem.
//
// Only distribution-level evidence is read: install.json under a .meta directory (written by cpanm,
// cpm, and carton), .packlist (written by every ExtUtils::MakeMaker install, including CPAN.pm), and
// an unpacked distribution's own META.json.
//
// The coverage boundary that follows from that:
//
//   - CPAN-client installs (cpanm, cpm, carton, CPAN.pm) are cataloged, wherever they live, including
//     local-lib trees such as an application's local/lib/perl5.
//   - Perl modules installed from distro packages are not cataloged here. They carry no CPAN-native
//     metadata at all, and are already reported by the deb, rpm, and apk catalogers. Reporting them
//     twice would be worse than not reporting them here.
//   - Vendored .pm trees, App::FatPacker output, and PAR archives are invisible. There is nothing on
//     disk that names a distribution or a version, and reading $VERSION out of a bare .pm names a
//     module rather than a distribution.
//   - A cpanfile or cpanfile.snapshot is not parsed. A carton application is covered through the
//     .meta tree that carton install writes, not through its lockfile.
package perl

import (
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// NewCpanInstalledCataloger returns a cataloger for CPAN distributions installed on disk.
// Globs are deliberately unanchored so local-lib trees (carton, cpanm -L) are found wherever they live.
func NewCpanInstalledCataloger() pkg.Cataloger {
	return generic.NewCataloger("perl-cpan-installed-cataloger").
		WithParserByGlobs(parseInstallJSON, "**/.meta/*/install.json").
		WithParserByGlobs(parsePacklist, "**/auto/**/.packlist").
		WithProcessors(mergeDistributions).
		WithResolvingProcessors(resolveDependencies)
}

// NewCpanMetaCataloger returns a cataloger for unpacked CPAN distributions (release tarballs,
// vendored distribution trees, and CPAN.pm build trees).
func NewCpanMetaCataloger() pkg.Cataloger {
	return generic.NewCataloger("perl-cpan-meta-cataloger").
		WithParserByGlobs(parseReleaseMetaJSON, "**/META.json")
}
