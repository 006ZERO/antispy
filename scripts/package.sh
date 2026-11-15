#!/usr/bin/env bash
# Builds the gateway binary and its release checksum.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:-}
destination=${2:-bin/release}
if [[ ! "$version" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ ]]; then
  echo 'Usage: scripts/package.sh VERSION [destination]' >&2
  exit 2
fi
platform="$(go env GOOS)-$(go env GOARCH)"
suffix=
if [[ "$platform" == windows-* ]]; then suffix=.exe; fi
name="antispy-$version-$platform$suffix"
mkdir -p "$destination"
CGO_ENABLED=0 go build -trimpath -o "$destination/$name" ./cmd/antispy
(cd "$destination" && sha256sum "$name" > "$name.sha256")
