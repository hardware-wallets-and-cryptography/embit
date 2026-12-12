#!/usr/bin/env bash
# Download elementsd (Apple Silicon build) for embit's integration tests
# (tests/integration), into hardening-notes/embit-hardening/elements (git-ignored).
# Run from anywhere in the repository:
#   bash hardening-notes/dep_install_elementsd.sh
# Pin and background: hardening-notes/dep_elementsd.md.
set -eu
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"

V=23.3.4
SHA256=087634e48dd69b5f3385d5c3749836f2eb0cb841124e99eb87b71d9a168932c0
F=elements-$V-arm64-apple-darwin.tar.gz
U=https://github.com/ElementsProject/elements/releases/download/elements-$V
E=hardening-notes/embit-hardening/elements

mkdir -p "$E"
cd "$E"
curl -fLO "$U/$F"
curl -fLO "$U/SHA256SUMS"
curl -fLO "$U/SHA256SUMS.asc"

# SHA256SUMS comes from the same page as the tarball: check the pinned hash too.
shasum -a 256 --ignore-missing -c SHA256SUMS
[ "$(shasum -a 256 "$F" | cut -d' ' -f1)" = "$SHA256" ] || {
  echo "$F: hash differs from the pin in dep_elementsd.md" >&2
  exit 1
}

tar -xzf "$F"

# The tarball's binaries carry no code signature, and macOS on Apple Silicon
# kills an unsigned arm64 executable at launch without a message. Sign them ad
# hoc (local only; names no developer). Sign again after every re-extract.
codesign --force --sign - "elements-$V/bin/"*
codesign --verify --verbose "elements-$V/bin/elementsd"

"./elements-$V/bin/elementsd" -version | head -1
