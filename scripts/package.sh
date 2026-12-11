#!/usr/bin/env bash
# Packs a release: dist/gwless-<version>.tar.gz and its .sha256.
#
#   scripts/package.sh v0.3.20
#
# The tarball holds the committed files of HEAD under gwless-<version>/,
# the same files the GitHub source download has.
set -euo pipefail

version="${1:?usage: scripts/package.sh <version>}"
version="${version#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $version" >&2; exit 1; }

root="$(cd "$(dirname "$0")/.." && pwd)"
have="$(git -C "$root" show HEAD:VERSION | tr -d '[:space:]')"
[[ "$have" == "$version" ]] || { echo "VERSION at HEAD is '$have', not '$version'" >&2; exit 1; }

name="gwless-$version"
mkdir -p "$root/dist"
out="$root/dist/$name.tar.gz"
# git archive is the same bytes for the same commit; gzip -n leaves out the time.
git -C "$root" archive --format=tar --prefix="$name/" HEAD | gzip -n -9 > "$out"
(cd "$root/dist" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "$out"
cat "$out.sha256"
