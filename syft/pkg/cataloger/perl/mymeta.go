package perl

import (
	"encoding/json"
	"path"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/file"
)

// cpanMeta models the parts of a CPAN Meta Spec document (META.json / MYMETA.json) that syft uses.
// The same shape covers both: MYMETA.json is the configure-time rendering of META.json.
type cpanMeta struct {
	Name     string                                  `json:"name"`
	Version  scalar                                  `json:"version"`
	Abstract string                                  `json:"abstract"`
	License  stringList                              `json:"license"`
	Provides map[string]providesEntry                `json:"provides"`
	Prereqs  map[string]map[string]map[string]scalar `json:"prereqs"` // phase -> relation -> module -> version
}

type providesEntry struct {
	Version scalar `json:"version"`
}

// scalar is a JSON value that CPAN metadata writes as either a quoted string or a bare number.
// Old distributions ship `"version": 1.23` where the spec calls for a string, and a strict string
// field there would fail the whole document rather than one field.
type scalar string

func (s *scalar) UnmarshalJSON(b []byte) error {
	raw := string(b)
	if raw == "null" {
		return nil
	}
	if len(raw) >= 2 && raw[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		*s = scalar(str)
		return nil
	}
	*s = scalar(raw)
	return nil
}

// stringList is a JSON value that is a list of strings in CPAN Meta Spec v2 but a bare string in v1.
type stringList []string

func (s *stringList) UnmarshalJSON(b []byte) error {
	var many []string
	if err := json.Unmarshal(b, &many); err == nil {
		*s = many
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*s = stringList{one}
	}
	return nil
}

// readMyMeta reads the MYMETA.json that cpanm, cpm, and carton write beside install.json. A missing or
// unreadable MYMETA is not an error: the distribution is still real, it just has fewer facts attached.
func readMyMeta(resolver file.Resolver, installJSONLocation file.Location) (*file.Location, *cpanMeta) {
	if resolver == nil {
		return nil, nil
	}

	p := path.Join(path.Dir(installJSONLocation.Path()), "MYMETA.json")

	locations, err := resolver.FilesByPath(p)
	if err != nil || len(locations) == 0 {
		return nil, nil
	}

	m, err := decodeMeta(resolver, locations[0])
	if err != nil {
		log.WithFields("path", p, "error", err).Debug("unable to parse CPAN MYMETA.json")
		return nil, nil
	}

	return &locations[0], m
}

func decodeMeta(resolver file.Resolver, location file.Location) (*cpanMeta, error) {
	reader, err := resolver.FileContentsByLocation(location)
	if err != nil {
		return nil, err
	}
	defer internal.CloseAndLogError(reader, location.Path())

	var m cpanMeta
	if err := json.NewDecoder(reader).Decode(&m); err != nil {
		return nil, err
	}

	return &m, nil
}

// prereqModules returns the module names this distribution requires at runtime and build time.
// develop and test phases are excluded: they describe how the distribution was authored, not what a
// deployed copy of it needs.
func (m *cpanMeta) prereqModules() []string {
	var modules []string
	for _, phase := range []string{"runtime", "build"} {
		for module := range m.Prereqs[phase]["requires"] {
			modules = append(modules, module)
		}
	}
	return modules
}
