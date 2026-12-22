#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
bundle="${CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
plugin_dir="$work/audiobookdownloader.koplugin"
mkdir -p "$plugin_dir/bin" release
cp plugin/*.lua "$plugin_dir/"
cp "$bundle" "$plugin_dir/bin/ca-bundle.crt"
GOOS=linux GOARCH=arm GOARM=7,softfloat CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$plugin_dir/bin/audiobook-downloader" .
archive="$(pwd)/release/audiobookdownloader.koplugin.zip"
# Use a new ZIP to prevent stale entries from previous builds.
archive_tmp="$work/ink-transfer.zip"
(cd "$work" && zip -qr "$archive_tmp" audiobookdownloader.koplugin)
mv "$archive_tmp" "$archive"
printf 'Release package: %s\n' "$archive"
