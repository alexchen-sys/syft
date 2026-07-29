package perl

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_distNameFromPacklistPath(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{path: "/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/auto/Text/CSV/.packlist", want: "Text-CSV"},
		{path: "/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/auto/IO/Socket/SSL/.packlist", want: "IO-Socket-SSL"},
		{path: "auto/URI/.packlist", want: "URI"},
		// the perl core install has a packlist with no auto/ segment; it must produce nothing
		{path: "/usr/local/lib/perl5/5.40.4/x86_64-linux/.packlist", want: ""},
		{path: "/some/auto/.packlist", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, distNameFromPacklistPath(tt.path))
		})
	}
}

func Test_mainModuleFile(t *testing.T) {
	files := []string{
		"/usr/local/lib/perl5/site_perl/5.40.4/Text/CSV_PP.pm",
		"/usr/local/lib/perl5/site_perl/5.40.4/Text/CSV.pm",
	}

	assert.Equal(t, "/usr/local/lib/perl5/site_perl/5.40.4/Text/CSV.pm", mainModuleFile("Text-CSV", files))
	assert.Equal(t, "", mainModuleFile("Text-CSV-XS", files))
}

func Test_versionFromPM(t *testing.T) {
	tests := []struct {
		name     string
		contents string
		want     string
	}{
		{name: "our, single quoted", contents: "package Text::CSV;\n\nour $VERSION = '2.06';\n", want: "2.06"},
		{name: "bare assignment", contents: "$VERSION = \"1.303\";\n", want: "1.303"},
		{name: "unquoted decimal", contents: "our $VERSION = 5.35;\n", want: "5.35"},
		{name: "v-string is preserved", contents: "our $VERSION = 'v1.1.4';\n", want: "v1.1.4"},
		// $XS_VERSION and friends must not be mistaken for $VERSION
		{name: "other version variables ignored", contents: "our $XS_VERSION = '9.99';\nour $VERSION = '1.00';\n", want: "1.00"},
		{name: "no version at all", contents: "package Foo;\n1;\n", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, versionFromPM(strings.NewReader(tt.contents)))
		})
	}
}
