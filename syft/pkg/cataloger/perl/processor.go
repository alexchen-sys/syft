package perl

import (
	"context"
	"path"
	"strings"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/dependency"
)

// mergeDistributions collapses the two kinds of installed evidence into one package per distribution.
// A distribution installed by cpanm has both an install.json and a .packlist.
//
// (name, version) alone is not enough to pair them. A packlist lives at auto/<Module>/.packlist, so its
// name is derived from a MODULE path, while install.json yields the distribution: libwww-perl's packlist
// is auto/LWP/.packlist and produces "LWP" against the distribution "libwww-perl". Those never collide,
// so pairing also consults the `provides` module map, which lists LWP under libwww-perl. Without that
// step every distribution whose main module is named differently from the distribution produces two
// packages, one with the right name and no version and one with the wrong name and the right version,
// and neither one matches an advisory.
func mergeDistributions(pkgs []pkg.Package, rels []artifact.Relationship, err error) ([]pkg.Package, []artifact.Relationship, error) {
	if len(pkgs) < 2 {
		return pkgs, rels, err
	}

	var merged []pkg.Package
	indexByKey := make(map[string]int)

	// install.json evidence is placed first so that the module index is complete before any packlist
	// package needs to resolve against it, independent of the order the parsers ran in
	ordered := make([]pkg.Package, 0, len(pkgs))
	for _, p := range pkgs {
		if hasDistributionMetadata(p) {
			ordered = append(ordered, p)
		}
	}
	for _, p := range pkgs {
		if !hasDistributionMetadata(p) {
			ordered = append(ordered, p)
		}
	}

	indexByModule := make(map[string]int)

	for _, p := range ordered {
		key := p.Name + "@" + p.Version
		if idx, exists := indexByKey[key]; exists {
			merged[idx] = mergeInto(merged[idx], p)
			continue
		}

		// a packlist package names a module, so fold it into whichever distribution provides it.
		// The version must agree, or be unreadable: two installs of the same distribution at
		// different versions in different lib trees are genuinely two packages, and the module
		// index alone cannot tell them apart.
		if !hasDistributionMetadata(p) {
			if idx, exists := indexByModule[moduleFromDashedName(p.Name)]; exists &&
				(p.Version == "" || p.Version == merged[idx].Version) {
				merged[idx] = mergeInto(merged[idx], p)
				continue
			}
		}

		indexByKey[key] = len(merged)
		for _, m := range providedModules(p) {
			// first distribution to claim a module wins; duplicate claims are not expected and
			// silently reassigning would make the result order dependent
			if _, taken := indexByModule[m]; !taken {
				indexByModule[m] = len(merged)
			}
		}
		merged = append(merged, p)
	}

	// locations and metadata drive the package ID, and both may have changed
	for i := range merged {
		merged[i].SetID()
	}

	return merged, rels, err
}

// moduleFromDashedName converts a packlist-derived name back into the module it came from, since
// auto/IO/Socket/SSL/.packlist flattens IO::Socket::SSL into IO-Socket-SSL.
func moduleFromDashedName(name string) string {
	return strings.ReplaceAll(name, "-", "::")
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
