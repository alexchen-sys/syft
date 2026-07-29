package pkg

// CpanDistributionEntry represents a CPAN distribution as it was found installed or unpacked on disk.
// Note: there is deliberately no name or version field here, both would be verbatim copies of the
// package name and version. Licenses live on the package and dependencies live in relationships.
type CpanDistributionEntry struct {
	// Author is the PAUSE ID of the distribution author (e.g. OALDERS), parsed out of Path
	Author string `json:"author,omitempty"`

	// Path is the raw PAUSE path of the release archive (e.g. O/OA/OALDERS/URI-5.35.tar.gz)
	Path string `json:"path,omitempty"`

	// Modules are the modules this distribution provides, sorted by name
	Modules []CpanModule `json:"modules,omitempty"`
}

// CpanModule is a single perl module provided by a CPAN distribution.
type CpanModule struct {
	// Name is the module name as it would be used in a perl `use` statement (e.g. URI::Escape)
	Name string `json:"name"`

	// Version is the module version, which may differ from the distribution version
	Version string `json:"version,omitempty"`
}
