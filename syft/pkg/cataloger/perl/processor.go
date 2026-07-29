package perl

import (
	"context"
	"path"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/dependency"
)

// mergeDistributions collapses the two kinds of installed evidence into one package per distribution.
// A distribution installed by cpanm has both an install.json and a .packlist; keying by (name, version)
// and merging is what lets the two parsers stay independent of each other's ordering.
func mergeDistributions(pkgs []pkg.Package, rels []artifact.Relationship, err error) ([]pkg.Package, []artifact.Relationship, error) {
	if len(pkgs) < 2 {
		return pkgs, rels, err
	}

	var merged []pkg.Package
	indexByKey := make(map[string]int)

	for _, p := range pkgs {
		key := p.Name + "@" + p.Version
		idx, exists := indexByKey[key]
		if !exists {
			indexByKey[key] = len(merged)
			merged = append(merged, p)
			continue
		}
		merged[idx] = mergeInto(merged[idx], p)
	}

	// locations and metadata drive the package ID, and both may have changed
	for i := range merged {
		merged[i].SetID()
	}

	return merged, rels, err
}

// mergeInto keeps the install.json-derived package, which is the higher fidelity of the two, and folds
// the other's evidence into it.
func mergeInto(a, b pkg.Package) pkg.Package {
	winner, loser := a, b
	if !hasDistributionMetadata(a) && hasDistributionMetadata(b) {
		winner, loser = b, a
	}

	locations := file.NewLocationSet(winner.Locations.ToSlice()...)
	locations.Add(loser.Locations.ToSlice()...)
	winner.Locations = locations

	licenses := pkg.NewLicenseSet(winner.Licenses.ToSlice()...)
	licenses.Add(loser.Licenses.ToSlice()...)
	winner.Licenses = licenses

	return winner
}

func hasDistributionMetadata(p pkg.Package) bool {
	md, ok := p.Metadata.(pkg.CpanDistributionEntry)
	return ok && (md.Path != "" || len(md.Modules) > 0)
}

// resolveDependencies turns MYMETA.json prereqs into relationships. Prereqs name modules while packages
// are keyed by distribution, so each prereq is looked up in the provides map of the cataloged set. A
// prereq that resolves to nothing (a core module such as Carp, strict, or perl, or a distribution that
// simply is not installed) is dropped rather than turned into a placeholder package.
func resolveDependencies(_ context.Context, resolver file.Resolver, pkgs []pkg.Package, rels []artifact.Relationship, err error) ([]pkg.Package, []artifact.Relationship, error) {
	if resolver == nil || len(pkgs) == 0 {
		return pkgs, rels, err
	}

	requires := make(map[artifact.ID][]string)
	for i := range pkgs {
		if pkgs[i].ID() == "" {
			pkgs[i].SetID()
		}
		requires[pkgs[i].ID()] = prereqModules(resolver, pkgs[i])
	}

	specifier := func(p pkg.Package) dependency.Specification {
		return dependency.Specification{
			ProvidesRequires: dependency.ProvidesRequires{
				Provides: providedModules(p),
				Requires: requires[p.ID()],
			},
		}
	}

	return pkgs, append(rels, dependency.Resolve(specifier, pkgs)...), err
}

func providedModules(p pkg.Package) []string {
	md, ok := p.Metadata.(pkg.CpanDistributionEntry)
	if !ok {
		return nil
	}

	modules := make([]string, 0, len(md.Modules))
	for _, m := range md.Modules {
		modules = append(modules, m.Name)
	}

	return modules
}

// prereqModules re-reads the MYMETA.json already recorded as evidence on the package. It is read a
// second time (the parser reads it for licenses) rather than carried on the package, since prereqs
// belong in relationships and not in the metadata struct.
func prereqModules(resolver file.Resolver, p pkg.Package) []string {
	for _, location := range p.Locations.ToSlice() {
		if path.Base(location.Path()) != "MYMETA.json" {
			continue
		}
		m, err := decodeMeta(resolver, location)
		if err != nil {
			continue
		}
		return m.prereqModules()
	}
	return nil
}
