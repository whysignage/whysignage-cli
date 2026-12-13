#!/usr/bin/env bash
# Build the tagged CLI for supported OS/architecture pairs without mutable deps.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

tag="${1:?usage: build-release.sh vMAJOR.MINOR.PATCH output-dir}"
out="${2:?usage: build-release.sh vMAJOR.MINOR.PATCH output-dir}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid release tag" >&2; exit 2; }
tag_version="${tag#v}"
compiled_version="$(go run ./cmd/whysignage-cli version --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"]["version"])')"
[[ "$compiled_version" == "$tag_version" ]] || { echo "Tag does not match the CLI version" >&2; exit 2; }
mkdir -p "$out"
out="$(cd -- "$out" && pwd)"
if [[ -n "$(ls -A "$out")" ]]; then echo "Release output directory must be empty" >&2; exit 2; fi
staging="$(mktemp -d)"
trap 'rm -rf -- "$staging"' EXIT

for os in linux darwin windows; do
  for arch in amd64 arm64; do
    target="$staging/$os-$arch"
    mkdir -p "$target"
    binary=whysignage-cli
    if [[ "$os" == windows ]]; then binary+=.exe; fi
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -mod=readonly -trimpath \
      -ldflags="-s -w" -o "$target/$binary" ./cmd/whysignage-cli
    cp LICENSE "$target/LICENSE"
    basename="whysignage-cli-${tag}-${os}-${arch}"
    if [[ "$os" == windows ]]; then
      (cd "$target" && zip -q "$out/$basename.zip" "$binary" LICENSE)
    else
      COPYFILE_DISABLE=1 tar -czf "$out/$basename.tar.gz" -C "$target" "$binary" LICENSE
    fi
  done
done
python3 - "$out" <<'PY'
import hashlib
import pathlib
import sys
out = pathlib.Path(sys.argv[1])
assets = sorted(out.glob("whysignage-cli-*"))
assert len(assets) == 6, "Unexpected number of release assets"
with (out / "SHA256SUMS.txt").open("x", encoding="utf-8", newline="\n") as checksums:
    for asset in assets:
        with asset.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        checksums.write(f"{digest}  {asset.name}\n")
PY
