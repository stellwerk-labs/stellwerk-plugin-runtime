#!/usr/bin/env bash
set -euo pipefail

# Build a plugin image from a signed and attested probe package and run it the
# way the chart's image transport does: no package mount, no init gate. A
# disposable key signs the package; only the pinned image pulls use a network.
# Both refusals stop at unpack-archive, which already verifies the signed
# graph; check.sh holds that the script still calls the gates after it.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/scripts/images.sh"

for command in docker oras jq shasum timeout python3 go tar; do
  command -v "$command" >/dev/null || { echo "$command is required" >&2; exit 1; }
done
platform="$(docker_platform)"
require_image "$cosign_image" "$platform"
# The runtime image built below exists only in the local daemon, which a
# docker-container builder cannot read.
export BUILDX_BUILDER=default

workspace="$(mktemp -d "${TMPDIR:-/tmp}/plugin-image-test.XXXXXX")"
run_id="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
runtime_image="stellwerk-plugin-runtime-image-test:$run_id"
plugin_image="stellwerk-plugin-image-test:$run_id"
plugin="plugin-image-test-$run_id"
cleanup() {
  docker rm -f "$plugin" >/dev/null 2>&1 || true
  docker image rm "$plugin_image" "$plugin_image-refused" "$runtime_image" >/dev/null 2>&1 || true
  rm -rf -- "$workspace"
}
trap cleanup EXIT

mkdir -p "$workspace/context"
CGO_ENABLED=0 GOOS=linux GOARCH="${platform#linux/}" GOWORK=off \
  go -C "$root" build -trimpath -o "$workspace/context/runtime-linux-${platform#linux/}" ./runtime
cp "$root/Dockerfile.runtime" "$workspace/context/Dockerfile.runtime"
"$root/scripts/collect-licenses.sh" "$workspace/context/licenses"
timeout -k 5s 120s docker build --quiet --network=none --platform "$platform" \
  --file "$workspace/context/Dockerfile.runtime" --tag "$runtime_image" "$workspace/context" >/dev/null

# A signed and attested package, and the plugin-only archive a publisher
# delivers: the OCI layout of the package with its three referrers.
"$root/scripts/build-package.sh" 1.0.0 "$workspace/source" >/dev/null
for key in approved wrong; do
  mkdir -m 0700 "$workspace/$key"
  COSIGN_PASSWORD='' quiet offline_cosign --mount "type=bind,src=$workspace/$key,dst=/keys" --workdir /keys \
    -- generate-key-pair
done
COSIGN_PASSWORD='' quiet "$root/scripts/sign-layout-manifest.sh" "$workspace/source" "$workspace/approved/cosign.key"
sbom_fixture "$workspace/sbom.spdx.json" 1.0.0
COSIGN_PASSWORD='' quiet "$root/scripts/attest-layout-manifest.sh" "$workspace/source" "$workspace/approved/cosign.key" \
  "$workspace/sbom.spdx.json"
(
  cd "$workspace/source/oci-layout"
  find oci-layout index.json blobs -type f | LC_ALL=C sort | tar --format=ustar -cf "$workspace/plugin.tar" -T -
)
release="$workspace/source/release.json"
plugin_id="$(jq -er .pluginId "$release")"
manifest_hash="$(jq -er .manifestSHA256 "$release")"
trust_bootstrap "$workspace/publishers.json" managed-key-no-tlog "$workspace/approved/cosign.pub" "$plugin_id"
trust_bootstrap "$workspace/publishers-wrong.json" managed-key-no-tlog "$workspace/wrong/cosign.pub" "$plugin_id"

# build ARCHIVE TRUST_BOOTSTRAP IMAGE builds with the pins of the release.
build() {
  "$root/scripts/build-plugin-image.sh" --archive "$1" --trust-bootstrap "$2" --runtime-image "$runtime_image" \
    --image "$3" --platform "$platform" --plugin-id "$plugin_id" --plugin-version 1.0.0 \
    --archive-sha256 "$(shasum -a 256 "$workspace/plugin.tar" | awk '{print $1}')" \
    --package-digest "$(jq -er .packageDigest "$release")" --manifest-sha256 "$manifest_hash" \
    --signature-digest "$(jq -er .signature.digest "$release")" \
    --sbom-digest "$(jq -er .attestations.sbom.digest "$release")" \
    --provenance-digest "$(jq -er .attestations.provenance.digest "$release")"
}

# refuse CASE REASON ARCHIVE TRUST_BOOTSTRAP: the build fails for REASON and
# leaves no image.
refuse() {
  local output
  if output="$(build "$3" "$4" "$plugin_image-refused" 2>&1)"; then
    echo "an image was built from $1" >&2
    exit 1
  fi
  if [[ "$output" != *"$2"* ]]; then
    echo "$1 was refused for another reason: $output" >&2
    exit 1
  fi
  if docker image inspect "$plugin_image-refused" >/dev/null 2>&1; then
    echo "the refused build from $1 left an image" >&2
    exit 1
  fi
}
cp "$workspace/plugin.tar" "$workspace/changed.tar"
printf 'x' >>"$workspace/changed.tar"
refuse "another publisher's key" "which publisher stellwerk does not pin" "$workspace/plugin.tar" "$workspace/publishers-wrong.json"
refuse "a changed archive" "archive SHA256 does not match" "$workspace/changed.tar" "$workspace/publishers.json"

image_digest="$(build "$workspace/plugin.tar" "$workspace/publishers.json" "$plugin_image")"
if [[ ! "$image_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "the build printed no image digest: $image_digest" >&2
  exit 1
fi

# The image runs as the chart starts it: read-only, as 65532, nothing mounted
# at /package. The plugin reports the verified package and the build's trust state.
installation_id="$(python3 -c 'import uuid; print(uuid.uuid4())')"
timeout -k 5s 30s docker run --detach --pull=never --platform "$platform" --name "$plugin" \
  --user 65532:65532 --read-only --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 32 --memory 256m --cpus 0.5 --tmpfs '/tmp:rw,noexec,nosuid,size=16m,mode=1777' \
  --tmpfs '/state:rw,noexec,nosuid,size=16m,uid=65532,gid=65532,mode=0700' \
  --publish 127.0.0.1::8080 --env STELLWERK_INSTALLATION_ID="$installation_id" "$plugin_image" \
  run --package-dir=/package --manifest=/package/plugin-manifest.json --state-file=/package/runtime-state.json \
  --plugin-id="$plugin_id" --plugin-version=1.0.0 --manifest-sha256="$manifest_hash" \
  --plugin-state=/state --listen=0.0.0.0:8080 >/dev/null
python3 - "$(docker port "$plugin" 8080/tcp | head -n 1)" "$plugin_id" "$installation_id" "$manifest_hash" <<'PY'
import json
import sys
import time
import urllib.request

address, plugin_id, installation_id, manifest_hash = sys.argv[1:]
for _ in range(50):
    try:
        with urllib.request.urlopen(f"http://{address}/v1/info", timeout=1) as response:
            info = json.load(response)
        break
    except OSError:
        time.sleep(0.1)
else:
    raise SystemExit("plugin image did not become ready")
assert info["id"] == plugin_id and info["version"] == "1.0.0", info
assert info["trust"] == "verified-local-key", info
assert info["uid"] == 65532 and info["pid"] == 1, info
assert info["installationId"] == installation_id and info["packageSha256"] == manifest_hash, info
PY
timeout -k 5s 30s docker stop --timeout 5 "$plugin" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$plugin")" = 0

echo "Plugin image passed: built from the signed archive after publisher, Cosign and validation gates ($platform); it runs without a package mount, and a foreign publisher or a changed archive builds nothing."
