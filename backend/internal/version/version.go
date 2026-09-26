// Package version exposes build metadata for the running Suar binary.
//
// Values are injected at build time via -ldflags, for example:
//
//	go build -ldflags "-X suar/internal/version.Version=0.1.2" ./cmd/suar
//
// The canonical project version lives in the repository-root VERSION file.
package version

import "runtime"

var (
	// Version is the semantic version (without the leading "v").
	Version = "dev"
	// Commit is the VCS revision the binary was built from, if known.
	Commit = "unknown"
	// BuildDate is the RFC 3339 build timestamp, if known.
	BuildDate = "unknown"
)

// Info is the public build information payload.
type Info struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"buildDate"`
	GoVersion string `json:"goVersion"`
}

// Get returns the build information of the running binary.
func Get() Info {
	return Info{
		Name:      "Suar",
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
	}
}
