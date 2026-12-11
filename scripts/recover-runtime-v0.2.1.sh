#!/usr/bin/env bash
# Authenticate the one retained Runtime producer without overwriting its OCI or draft.
set -euo pipefail
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/images.sh
source "$root/scripts/images.sh"
mode="${1:?expected prepare, verify-inputs, verify-existing or complete}"
work="$(realpath -m "${2:?evidence directory required}")"
output="$work/original"
repo=stellwerk-labs/stellwerk-plugin-runtime
image=ghcr.io/$repo
chart=ghcr.io/stellwerk-labs/charts/native-plugin-runtime
version=0.2.1
source_sha=a402414656f6952e16baf8e54ba99516b0014921
recovery_parent=b6171979c8433c7f931e93c968a852f4e7550868
tag_obj=67b8b44c9f805bd0f7f8a701c34a5cc173ab6870
digest=sha256:776bdcc8d6c2fcc86dc0aa4d6bd46fa0e720d35b0f913b445997f1815e389f3b
amd=sha256:34a8ce5c4a75f282487c53c05de2a4a3500d44cc506f42ed92e5de89fb0ff8fe
arm=sha256:57800691e97c19e95422cfb79c871cff6e74f5552c98bc069084f47914e8a485
chart_digest=sha256:3e291c99c83d74c558bbef8f49c720b9c16e06ca68c22c9b36fc0843a06ec232
chart_sha=1c0497e75b997bd5c68e419f6a8e79291c287a0c04ab3d34c0ebf4857ba7a81b
zip_sha=d783319c04b418f8517a61f69e20b7a40cf50871bd630fd96c9918774edb1046
notes_sha=c7595d30eff89d1ffd5fa3cf004a66b44fb0d2c171691ee8ce8012bcff713baa
build_checksums=04b99c4f59bf13a7a267d239772e27f01c4715e5c6b9fa642939d53635f8b922
draft=477879852
artifact=16499372874
producer=48741675307
workflow="$repo/.github/workflows/recover-runtime-v0.2.1.yaml@refs/heads/main"
anonymous="$work/anonymous"

checksum() {
  printf '%s  %s\n' "$1" "$2" | sha256sum --check --strict --quiet
}

require_caller() {
  [[ "${GITHUB_ACTIONS:-}" == true && "${GITHUB_REPOSITORY:-}" == "$repo" && "${GITHUB_ACTOR_ID:-}" == 17740199 ]]
  [[ "${GITHUB_EVENT_NAME:-}" == workflow_dispatch && "${GITHUB_RUN_ATTEMPT:-}" == 1 && "${GITHUB_WORKFLOW_REF:-}" == "$workflow" ]]
  [[ "$GITHUB_SHA" == "$GITHUB_WORKFLOW_SHA" && "$(git -C "$root" rev-parse HEAD^)" == "$recovery_parent" &&
        "$(git -C "$root" rev-parse HEAD)" == "$GITHUB_SHA" ]]
  # The previous recovery Main is present even in a depth-2 checkout.
  test "$(git -C "$root" cat-file commit "$recovery_parent" |
    awk '/^$/{header=0} /^parent / && header {print $2} BEGIN {header=1}')" = "$source_sha"
  gh api "repos/$repo/actions/runs/$GITHUB_RUN_ID" | jq -e --arg sha "$GITHUB_SHA" '
    .event == "workflow_dispatch" and .head_branch == "main" and .head_sha == $sha and .run_attempt == 1
    and .actor.id == 17740199 and .path == ".github/workflows/recover-runtime-v0.2.1.yaml"
  ' >/dev/null
}

verify_inputs() {
  checksum "$zip_sha" "$work/original.zip"
  checksum "$notes_sha" "$output/release-notes.md"
  checksum "$build_checksums" "$output/BUILD-SHA256SUMS"
  checksum "$chart_sha" "$output/native-plugin-runtime-$version.tgz"
  (cd "$output" && sha256sum --check --strict --quiet BUILD-SHA256SUMS && sha256sum --check --strict --quiet SHA256SUMS)
  jq -e --arg source "$source_sha" --arg digest "$digest" '
    .source.commit == $source and (.source.dirty | not) and .version == "0.2.1" and .image.digest == $digest
  ' "$output/release.json" >/dev/null
  jq -e --arg source "$source_sha" --arg tag "$tag_obj" --arg notes "$notes_sha" '
    .buildDefinition.externalParameters == {version:"0.2.1",releaseNotesSHA256:$notes}
    and .buildDefinition.resolvedDependencies[0].digest == {gitCommit:$source,gitTagObject:$tag}
    and .runDetails.metadata.invocationId == "https://github.com/stellwerk-labs/stellwerk-plugin-runtime/actions/runs/48741675307/attempts/1"
  ' "$output/source-provenance.json" >/dev/null
  "$root/scripts/scan-release-content.sh" "$output" "${RELEASE_FORBIDDEN_LITERAL:-}"
}

verify_registry() {
  test "$(oras resolve --registry-config "$anonymous/config.json" "$image:v$version")" = "$digest"
  test "$(oras resolve --registry-config "$anonymous/config.json" "$chart:$version")" = "$chart_digest"
  for subject in "$digest" "$amd" "$arm"; do
    oras manifest fetch --registry-config "$anonymous/config.json" "$image@$subject" |
      cmp - "$output/runtime-image/blobs/sha256/${subject#sha256:}"
  done
  oras manifest fetch --registry-config "$anonymous/config.json" "$chart@$chart_digest" |
    jq -e --arg digest "sha256:$chart_sha" '.layers | length == 1 and .[0].digest == $digest' >/dev/null
  for subject in "$image@$digest" "$image@$amd" "$image@$arm" "$chart@$chart_digest"; do
    oras discover --format json --registry-config "$anonymous/config.json" "$subject" |
      jq -e --arg digest "${subject##*@}" '.digest == $digest and (.referrers | length == 0)' >/dev/null
  done
}

require_draft() {
  local asset_count="$1"
  gh api "repos/$repo/git/ref/tags/v$version" | jq -e --arg tag "$tag_obj" '.object.type == "tag" and .object.sha == $tag' >/dev/null
  gh api "repos/$repo/git/tags/$tag_obj" |
    jq -e --arg source "$source_sha" '.object.sha == $source and .verification.verified' >/dev/null
  test "$(gh api "repos/$repo/releases/latest" --jq .id)" = 476309774
  gh api "repos/$repo/releases/$draft" | jq -e --rawfile notes "$output/release-notes.md" --argjson count "$asset_count" '
    .tag_name == "v0.2.1" and .draft and (.prerelease | not) and .published_at == null
    and (.assets | length) == $count and .body == $notes
  ' >/dev/null
}

case "$mode" in
  prepare)
    require_caller
    mkdir "$work" "$output" "$anonymous"
    printf '{}\n' > "$anonymous/config.json"
    gh api "repos/$repo/actions/artifacts/$artifact" |
      jq -e --arg source "$source_sha" --arg digest "sha256:$zip_sha" --argjson run "$producer" '
        .name == "runtime-release-48741675307-1" and (.expired | not) and .digest == $digest
        and .workflow_run.id == $run and .workflow_run.head_sha == $source
      ' >/dev/null
    gh api "repos/$repo/actions/artifacts/$artifact/zip" > "$work/original.zip"
    checksum "$zip_sha" "$work/original.zip"
    python3 -m zipfile -e "$work/original.zip" "$output"
    verify_inputs
    verify_registry
    require_draft 0
    exit 0
    ;;
  verify-inputs)
    verify_inputs
    exit 0
    ;;
  verify-existing)
    verify_inputs
    verify_registry
    require_draft 0
    exit 0
    ;;
  complete)
    require_caller
    verify_inputs
    verify_registry
    require_draft 0
    ;;
  *)
    exit 2
    ;;
esac

binary="${COSIGN_RECOVERY_BINARY:?verified replacement signer required}"
[[ "$binary" == /* && -f "$binary" && ! -L "$binary" ]]
checksum 91bc93582bdcb9f1942ee56f2bc779f85f2490edd6ad00c1e4aec333b3a83664 "$binary"
export DOCKER_CONFIG="$work/docker"
mkdir "$DOCKER_CONFIG"
printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin >/dev/null
require_image "$cosign_image" "$(docker_platform)"
issuer=https://token.actions.githubusercontent.com
verification=(--certificate-identity "https://github.com/$workflow" --certificate-oidc-issuer "$issuer"
  --certificate-github-workflow-sha "$GITHUB_WORKFLOW_SHA")
cosign_release() {
  local oidc=()
  if [[ "$DOCKER_CONFIG" != "$anonymous" ]]; then
    oidc=(--env GITHUB_ACTIONS --env ACTIONS_ID_TOKEN_REQUEST_URL --env ACTIONS_ID_TOKEN_REQUEST_TOKEN)
  fi
  timeout -k 5s 120s docker run --rm --pull=never --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,noexec,nosuid,size=32m,mode=1777 --env HOME=/tmp --env DOCKER_CONFIG=/docker \
    "${oidc[@]}" --entrypoint /ko-app/cosign --mount "type=bind,src=$binary,dst=/ko-app/cosign,readonly" \
    --mount "type=bind,src=$DOCKER_CONFIG,dst=/docker,readonly" \
    --mount "type=bind,src=$output,dst=/release" "$cosign_image" "$@"
}
sign_image() {
  local subject="$1"
  cosign_release sign --yes --oidc-provider github-actions "$subject" >/dev/null
  cosign_release attest --yes --oidc-provider github-actions --type slsaprovenance1 \
    --predicate /release/source-provenance.json "$subject" >/dev/null
  cosign_release verify "${verification[@]}" "$subject" >/dev/null
  cosign_release verify-attestation "${verification[@]}" --type slsaprovenance1 \
    --output json "$subject" >"$output/verified-provenance.json"
  python3 "$root/scripts/release_policy.py" statement "$output/verified-provenance.json" \
    "${subject##*@}" https://slsa.dev/provenance/v1 "$output/source-provenance.json"
}
sign_image "$image@$digest"
sign_image "$chart@$chart_digest"
for arch in amd64 arm64; do
  platform_digest="$(oras resolve --oci-layout "$output/runtime-image:runtime-$arch")"
  sign_image "$image@$platform_digest"
  for subject in "$image@$digest" "$image@$platform_digest"; do
    cosign_release attest --yes --oidc-provider github-actions --type spdxjson \
      --predicate "/release/runtime-image-linux-$arch.spdx.json" "$subject" >/dev/null
    cosign_release verify-attestation "${verification[@]}" --type spdxjson --output json "$subject" >"$output/verified-sbom.json"
    python3 "$root/scripts/release_policy.py" statement "$output/verified-sbom.json" \
      "${subject##*@}" https://spdx.dev/Document "$output/runtime-image-linux-$arch.spdx.json"
  done
done

# Sign the checksum manifest and each downloadable archive. SPDX/provenance
# bundles bind their predicates to the archive's own digest, not the image.
for file in "$output/SHA256SUMS" "$output/"*.tar.gz "$output/"*.tgz; do
  name="$(basename "$file")"
  cosign_release sign-blob --yes --oidc-provider github-actions --bundle "/release/$name.sigstore.json" "/release/$name" >/dev/null
  cosign_release verify-blob "${verification[@]}" --bundle "/release/$name.sigstore.json" "/release/$name" >/dev/null
  if [ "$name" = SHA256SUMS ]; then continue; fi
  file_digest="$(shasum -a 256 "$file" | awk '{print $1}')"
  cosign_release attest-blob --yes --oidc-provider github-actions --type slsaprovenance1 \
    --predicate /release/source-provenance.json --bundle "/release/$name.provenance.sigstore.json" "/release/$name" >/dev/null
  cosign_release verify-blob-attestation "${verification[@]}" --type slsaprovenance1 \
    --bundle "/release/$name.provenance.sigstore.json" "/release/$name" >/dev/null
  python3 "$root/scripts/release_policy.py" statement "$output/$name.provenance.sigstore.json" \
    "$file_digest" https://slsa.dev/provenance/v1 "$output/source-provenance.json"
  if [[ "$name" == *.tar.gz ]]; then
    arch="${name%.tar.gz}"; arch="${arch##*_}"
    cosign_release attest-blob --yes --oidc-provider github-actions --type spdxjson \
      --predicate "/release/runtime-archive-linux-$arch.spdx.json" \
      --bundle "/release/$name.sbom.sigstore.json" "/release/$name" >/dev/null
    cosign_release verify-blob-attestation "${verification[@]}" --type spdxjson \
      --bundle "/release/$name.sbom.sigstore.json" "/release/$name" >/dev/null
    python3 "$root/scripts/release_policy.py" statement "$output/$name.sbom.sigstore.json" \
      "$file_digest" https://spdx.dev/Document "$output/runtime-archive-linux-$arch.spdx.json"
  fi
done

DOCKER_CONFIG="$anonymous" cosign_release verify "${verification[@]}" "$image@$digest" >/dev/null
DOCKER_CONFIG="$anonymous" cosign_release verify "${verification[@]}" "$chart@$chart_digest" >/dev/null
assets=("$output/"*.tar.gz "$output/"*.tgz "$output/"*.spdx.json "$output/"*.sigstore.json
  "$output/SHA256SUMS" "$output/release.json" "$output/source-provenance.json")
(cd "$output" && sha256sum --check --strict --quiet SHA256SUMS)
"$root/scripts/scan-release-content.sh" "$output" "${RELEASE_FORBIDDEN_LITERAL:-}"
require_draft 0
mkdir "$work/uploads" "$work/draft-download"
for file in "${assets[@]}"; do
  name="$(basename "$file")"
  [[ "$name" =~ ^[A-Za-z0-9._-]+$ ]]
  expected="sha256:$(sha256sum "$file" | cut -d' ' -f1)"
  size="$(stat -c '%s' "$file")"
  reply="$work/uploads/$name.json"
  # Fixed release ID and create-only API. Stop after any uncertain or non-201 response.
  status="$(printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" |
    curl -q --config - --silent --show-error --proto '=https' --max-time 120 --retry 0 \
      --header 'Content-Type: application/octet-stream' --request POST --data-binary "@$file" \
      --output "$reply" --write-out '%{http_code}' \
      "https://uploads.github.com/repos/$repo/releases/$draft/assets?name=$name")"
  test "$status" = 201
  asset_id="$(jq -er --arg name "$name" --arg digest "$expected" --argjson size "$size" '
    select(.name == $name and .state == "uploaded" and .digest == $digest and .size == $size) | .id | numbers
  ' "$reply")"
  gh api "repos/$repo/releases/$draft" | jq -e --argjson id "$asset_id" --arg digest "$expected" '
    .draft and any(.assets[]; .id == $id and .digest == $digest)
  ' >/dev/null
  gh api -H 'Accept: application/octet-stream' "repos/$repo/releases/assets/$asset_id" > "$work/draft-download/$name"
  cmp "$file" "$work/draft-download/$name"
done
require_draft "${#assets[@]}"
jq -n --arg source "$source_sha" --arg index "$digest" --arg chart "$chart_digest" \
  --arg caller "$GITHUB_WORKFLOW_SHA" --argjson producer "$producer" --argjson recovery "$GITHUB_RUN_ID" \
  --argjson draft "$draft" --argjson assets "${#assets[@]}" \
  '{source:$source,index:$index,chart:$chart,originalProducer:$producer,recoveryRun:$recovery,recoveryWorkflowSHA:$caller,draft:$draft,assets:$assets}' \
  > "$work/RECOVERY.json"
