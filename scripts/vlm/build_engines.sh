#!/usr/bin/env bash
# Build the VLM discovery engines image from the pinned versions and checksums. Run from the repository root.
# Usage: scripts/vlm/build_engines.sh [tag]        (default tag: the short git commit)
# Nothing is started; the image is built locally only. The Dockerfile fails the build if any download does not match its checksum.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
sha="$(git rev-parse --short HEAD)"
tag="${1:-novrsoc-vlm-engines:${sha}}"
args=()
while read -r name version hash; do
  case "${name}" in ''|\#*) continue ;; esac
  up="$(echo "${name}" | tr '[:lower:]' '[:upper:]')"
  [[ "${hash}" =~ ^[0-9a-f]{64}$ ]] || { echo "bad checksum for ${name} in deploy/docker/vlm-engines.checksums" >&2; exit 1; }
  args+=(--build-arg "PD_VERSION_${up}=${version}" --build-arg "PD_SHA256_${up}=${hash}")
done < deploy/docker/vlm-engines.checksums
[ "${#args[@]}" -eq 12 ] || { echo "expected three tools in deploy/docker/vlm-engines.checksums" >&2; exit 1; }
docker build -f deploy/docker/vlm-engines.Dockerfile -t "${tag}" --build-arg "NOVRSOC_GIT_SHA=${sha}" "${args[@]}" .
echo "built ${tag}"
