package perl

import (
	"context"
	"encoding/json"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// installJSON is the record cpanm (>= 1.5000), cpm, and carton write for every distribution they install.
type installJSON struct {
	Name     string                   `json:"name"`
	Version  scalar                   `json:"version"`
	Pathname string                   `json:"pathname"` // PAUSE path, e.g. O/OA/OALDERS/URI-5.35.tar.gz
	Provides map[string]providesEntry `json:"provides"`
}

func parseInstallJSON(ctx context.Context, resolver file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	var doc installJSON
	if err := json.NewDecoder(reader).Decode(&doc); err != nil {
		log.WithFields("path", reader.Path(), "error", err).Debug("unable to parse CPAN install.json")
		return nil, nil, nil
	}

	// name and version are read as fields, never split out of the containing directory name:
	// CPAN-02Packages-Search-v1.0.0 is ambiguous under any splitting rule.
	if doc.Name == "" || doc.Version == "" {
		log.WithFields("path", reader.Path()).Debug("CPAN install.json is missing a name or version")
		return nil, nil, nil
	}

	locations := []file.Location{reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)}

	var licenses []pkg.License
	if myMetaLocation, myMeta := readMyMeta(resolver, reader.Location); myMeta != nil {
		licenses = pkg.NewLicensesFromLocationWithContext(ctx, *myMetaLocation, myMeta.License...)
		locations = append(locations, myMetaLocation.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation))
	}

	md := pkg.CpanDistributionEntry{
		Author:  authorFromPathname(doc.Pathname),
		Path:    doc.Pathname,
		Modules: modulesFromProvides(doc.Provides),
	}

	return []pkg.Package{newCpanPackage(doc.Name, string(doc.Version), md, licenses, locations...)}, nil, nil
}
