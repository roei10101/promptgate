package main

import (
	"runtime/debug"
	"strings"
)

// version is set at build time with -ldflags "-X main.version=...". Builds
// without it, such as go install, fall back to the module version.
var version = ""

func init() {
	if version == "" {
		version = moduleVersion(debug.ReadBuildInfo())
	}
}

// moduleVersion returns the version the Go toolchain recorded for the main
// module, without the leading "v" so it reads like a release build, or
// "dev" when there is none.
func moduleVersion(info *debug.BuildInfo, ok bool) string {
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}
