#!/usr/bin/env bash
set -euo pipefail

# Build a plugin image for package.transport=image: the runtime image plus one
# package at /package. Every gate the chart runs in a Pod for a fetched package
# runs here first, without a network: unpack-archive (archive hash, signed
# graph, publisher trust), verify-publisher, independent Cosign verification of
# the signature and each attestation, and validate for each platform.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/scripts/images.sh"

usage='usage: build-plugin-image.sh --archive PLUGIN_TAR --trust-bootstrap PUBLISHERS_JSON
  --runtime-image REFERENCE --image NAME:TAG --plugin-id ID --plugin-version VERSION
  --archive-sha256 HEX --package-digest sha256:HEX --manifest-sha256 HEX --signature-digest sha256:HEX
  [--sbom-digest sha256:HEX] [--provenance-digest sha256:HEX] [--installed-digest sha256:HEX]
  [--platform linux/amd64,linux/arm64] [--push]

Without --push the image is loaded into the local Docker daemon, which takes one platform.'
archive='' bootstrap='' runtime_image='' image='' plugin_id='' plugin_version='' manifest_hash=''
sbom='' provenance='' installed='' platforms='' push=false pins=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --push) push=true; shift; continue ;;
    --*) [ "$#" -ge 2 ] || { echo "$usage" >&2; exit 2; } ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  case "$1" in
    --archive) archive="$2" ;;
    --trust-bootstrap) bootstrap="$2" ;;
    --runtime-image) runtime_image="$2" ;;
    --image) image="$2" ;;
    --platform) platforms="$2" ;;
    --plugin-id) plugin_id="$2"; pins+=("$1=$2") ;;
    --plugin-version) plugin_version="$2"; pins+=("$1=$2") ;;
    --manifest-sha256) manifest_hash="$2"; pins+=("$1=$2") ;;
    --sbom-digest) sbom="$2"; pins+=("$1=$2") ;;
    --provenance-digest) provenance="$2"; pins+=("$1=$2") ;;
    --installed-digest) installed="$2"; pins+=("$1=$2") ;;
    --archive-sha256 | --package-digest | --signature-digest) pins+=("$1=$2") ;;
    *) echo "$usage" >&2; exit 2 ;;
  esac
  shift 2
done
for required in "$archive" "$bootstrap" "$runtime_image" "$image" "$plugin_id" "$plugin_version" "$manifest_hash"; do
  [ -n "$required" ] || { echo "$usage" >&2; exit 2; }
done
for command in docker jq timeout; do
  command -v "$command" >/dev/null || { echo "$command is required" >&2; exit 1; }
done
docker buildx version >/dev/null 2>&1 || { echo "docker buildx is required" >&2; exit 1; }
host_platform="$(docker_platform)"
platforms="${platforms:-$host_platform}"
case ",$platforms," in
  ,linux/amd64, | ,linux/arm64, | ,linux/amd64,linux/arm64, | ,linux/arm64,linux/amd64,) ;;
  *) echo "--platform takes linux/amd64, linux/arm64 or both" >&2; exit 2 ;;
esac
if [ "$push" = false ] && [[ "$platforms" == *,* ]]; then
  echo "a multi-platform image cannot be loaded locally; use --push" >&2
  exit 2
fi
# The gates run the local runtime image, the build resolves it again. Only a
# digest keeps a pushed image on the launcher that ran the gates.
if [ "$push" = true ] && [[ "$runtime_image" != *@sha256:* ]]; then
  echo "--push needs --runtime-image pinned by @sha256 digest" >&2
  exit 2
fi
for input in "$archive" "$bootstrap"; do
  [ -f "$input" ] || { echo "not a file: $input" >&2; exit 2; }
done
archive="$(cd "$(dirname "$archive")" && pwd)/$(basename "$archive")"
bootstrap="$(cd "$(dirname "$bootstrap")" && pwd)/$(basename "$bootstrap")"

require_image "$cosign_image" "$host_platform"
if ! docker image inspect "$runtime_image" >/dev/null 2>&1; then
  timeout -k 5s 120s docker pull --quiet --platform "$host_platform" "$runtime_image" >/dev/null
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/plugin-image.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/context/package" "$work/evidence" "$work/verify" "$work/tmp"

# launcher runs the runtime image's own launcher on the host platform, offline,
# as the calling user, with the work directory as its only writable place.
launcher() {
  timeout -k 5s 300s docker run --rm --pull=never --platform "$host_platform" --network none --read-only \
    --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges --env TMPDIR=/work/tmp \
    --mount "type=bind,src=$work,dst=/work" --mount "type=bind,src=$archive,dst=/in/plugin.tar,readonly" \
    --mount "type=bind,src=$bootstrap,dst=/in/publishers.json,readonly" "$runtime_image" "$@"
}

launcher unpack-archive --archive=/in/plugin.tar --trust-bootstrap=/in/publishers.json \
  --package-dir=/work/context/package --evidence-dir=/work/evidence "${pins[@]}"

bundles=()
[ -z "$sbom" ] || bundles+=(--sbom-bundle=/work/evidence/sbom/sbom.sigstore.json)
[ -z "$provenance" ] || bundles+=(--provenance-bundle=/work/evidence/provenance/provenance.sigstore.json)
launcher verify-publisher --trust-bootstrap=/in/publishers.json --bundle=/work/evidence/oci-manifest.sigstore.json \
  ${bundles[@]+"${bundles[@]}"} --oci-manifest=/work/context/package/oci-manifest.json --plugin-id="$plugin_id" \
  --key-dir=/work/verify ${installed:+"--installed-digest=$installed"}

quiet offline_cosign --mount "type=bind,src=$work,dst=/work,readonly" -- verify-blob --insecure-ignore-tlog \
  --key=/work/verify/package.pub --bundle=/work/evidence/oci-manifest.sigstore.json /work/context/package/oci-manifest.json
attestation() {
  quiet offline_cosign --mount "type=bind,src=$work,dst=/work,readonly" -- verify-blob-attestation \
    --insecure-ignore-tlog --key="/work/verify/$1.pub" --type="$2" \
    --bundle="/work/evidence/$1/$1.sigstore.json" /work/context/package/oci-manifest.json
}
[ -z "$sbom" ] || attestation sbom "$sbom_predicate_type"
[ -z "$provenance" ] || attestation provenance "$provenance_predicate_type"

IFS=, read -r -a platform_list <<<"$platforms"
for platform in "${platform_list[@]}"; do
  mkdir "$work/context/state-${platform#linux/}"
  launcher validate --package-dir=/work/context/package --manifest=/work/context/package/plugin-manifest.json \
    --state-file="/work/context/state-${platform#linux/}/runtime-state.json" --plugin-id="$plugin_id" \
    --plugin-version="$plugin_version" --manifest-sha256="$manifest_hash" --platform="$platform" \
    --trust-state=verified-local-key
done

output=(--load)
[ "$push" = false ] || output=(--push)
timeout -k 5s 600s docker buildx build --quiet --platform "$platforms" --provenance=false --sbom=false \
  --build-arg "RUNTIME_IMAGE=$runtime_image" --file "$root/Dockerfile.plugin" --tag "$image" \
  --metadata-file "$work/metadata.json" "${output[@]}" "$work/context" >/dev/null
jq -er '."containerimage.digest"' "$work/metadata.json"
