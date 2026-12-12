#!/usr/bin/env bash
# Build step for the hosted playground. The build image does not ship a
# recent Go toolchain, so download the version this module is tested with.
set -euo pipefail

GO_VERSION="1.24.7"

if ! command -v go >/dev/null || [[ "$(go env GOVERSION)" != "go${GO_VERSION}" ]]; then
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" | tar -xz -C /tmp
  export PATH="/tmp/go/bin:${PATH}"
fi

go version
make web
