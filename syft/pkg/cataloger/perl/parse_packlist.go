package perl

import (
	"bufio"
	"context"
	"io"
	"regexp"
	"strings"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// versionPattern matches the $VERSION assignment perl modules declare, e.g. `our $VERSION = '2.06';`.
// The leading `$` prevents matching $XS_VERSION and friends, and the value is captured as written so
// that both decimal (1.303) and v-string (v1.1.4) forms survive intact.
var versionPattern = regexp.MustCompile(`^[ \t]*(?:our[ \t]+|my[ \t]+)?\$VERSION[ \t]*=[ \t]*['"]?(v?[0-9][0-9._]*)`)

// parsePacklist catalogs a distribution installed by any ExtUtils::MakeMaker or Module::Build run,
// which covers CPAN.pm (which writes no .meta) and the perl image's own preinstalled distributions.
func parsePacklist(_ context.Context, resolver file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	name := distNameFromPacklistPath(reader.Path())
	if name == "" {
		// the perl core packlist has no auto/<Dist> segment; it lists thousands of files and describes
		// no single distribution
		return nil, nil, nil
	}

	var files []string
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		// packlist lines are "<path>" or "<path> type=link from=<path>"
		if f := strings.TrimSpace(strings.SplitN(scanner.Text(), " ", 2)[0]); f != "" {
			files = append(files, f)
		}
	}

	locations := []file.Location{reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)}

	// a distribution with no readable version is still reported, so that it stays visible
	var version string
	if pmLocation, ok := findFile(resolver, mainModuleFile(name, files)); ok {
		version = readVersionFromPM(resolver, pmLocation)
		locations = append(locations, pmLocation.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation))
	}

	return []pkg.Package{newCpanPackage(name, version, pkg.CpanDistributionEntry{}, nil, locations...)}, nil, nil
}

// distNameFromPacklistPath derives the distribution name from the packlist path, e.g.
// .../auto/IO/Socket/SSL/.packlist yields IO-Socket-SSL. A path with no auto/ segment yields "".
func distNameFromPacklistPath(p string) string {
	parts := strings.Split(strings.Trim(p, "/"), "/")

	last := -1
	for i, part := range parts {
		if part == "auto" {
			last = i
		}
	}

	if last < 0 || last+1 >= len(parts)-1 {
		return ""
	}

	return strings.Join(parts[last+1:len(parts)-1], "-")
}

// mainModuleFile picks the .pm file in the packlist that corresponds to the distribution's main module,
// e.g. Text-CSV is expected to install Text/CSV.pm.
//
// The suffix can match more than one entry, and taking the first is wrong: libwww-perl's packlist lists
// both Bundle/LWP.pm (5.835) and LWP.pm (5.836), with the Bundle copy first. The main module sits at the
// lib root, so the shallowest match is the right one; a nested match is some other module that merely
// ends in the same basename.
func mainModuleFile(dist string, files []string) string {
	suffix := "/" + strings.ReplaceAll(dist, "-", "/") + ".pm"

	best := ""
	bestDepth := 0
	for _, f := range files {
		if !strings.HasSuffix(f, suffix) {
			continue
		}
		if depth := strings.Count(f, "/"); best == "" || depth < bestDepth {
			best, bestDepth = f, depth
		}
	}

	return best
}

func findFile(resolver file.Resolver, p string) (file.Location, bool) {
	if resolver == nil || p == "" {
		return file.Location{}, false
	}
	locations, err := resolver.FilesByPath(p)
	if err != nil || len(locations) == 0 {
		return file.Location{}, false
	}
	return locations[0], true
}

func readVersionFromPM(resolver file.Resolver, location file.Location) string {
	reader, err := resolver.FileContentsByLocation(location)
	if err != nil {
		return ""
	}
	defer internal.CloseAndLogError(reader, location.Path())

	return versionFromPM(reader)
}

func versionFromPM(r io.Reader) string {
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		if match := versionPattern.FindStringSubmatch(scanner.Text()); match != nil {
			return strings.TrimRight(match[1], ".")
		}
	}
	return ""
}
