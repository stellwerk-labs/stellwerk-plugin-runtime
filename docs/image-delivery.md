# Plugin image delivery

Use a runtime and chart release that has the `image` transport and
`unpack-archive`; an older chart refuses the transport.

With `package.transport: image` the plugin package is part of the image that
`images.runtime` names. The Pod downloads nothing and runs no verification init
containers. The image is the unchanged runtime image plus one package:

| Path in the image | Content |
|---|---|
| `/runtime` | The runtime launcher of the runtime release the image was built from |
| `/package` | The files of one verified plugin package: `plugin-manifest.json`, the executables, the UI assets and `oci-manifest.json` |
| `/package/runtime-state.json` | The validation receipt for the image's platform, written by `validate` when the image was built |

The image needs `/runtime` at that path: the token sidecar's probes execute
it. The receipt is per platform, so each platform of a multi-platform image
carries its own.

## What moves to build time

The publisher of the image runs the gates that the `oci` and `https` transports
run in every Pod: the publisher trust bootstrap (`verify-publisher`), the
independent Cosign verification of the package signature and of the SBOM and
provenance attestations, and `validate` for each platform. `unpack-archive`
materializes a published `plugin.tar` for these gates without a network:

```sh
mkdir package evidence   # both must exist and be empty
runtime unpack-archive --archive=plugin.tar --archive-sha256=<64 hex> \
  --package-digest=sha256:<64 hex> --signature-digest=sha256:<64 hex> \
  --sbom-digest=sha256:<64 hex> --provenance-digest=sha256:<64 hex> \
  --manifest-sha256=<64 hex> --plugin-id=dev.example.plugin --plugin-version=1.0.0 \
  --trust-bootstrap=publishers.json --package-dir="$PWD/package" --evidence-dir="$PWD/evidence"
```

## What the operator gives up

Compared with `oci` and `https`, where every Pod verifies before it runs:

- **No in-cluster publisher verification.** The cluster no longer checks the
  package signature against a trust bootstrap that the operator supplies. What
  the operator trusts is the image digest in `images.runtime`. Obtain it from
  the approved release record, independently of the registry, and verify the
  image signature with your own admission policy if you require an in-cluster
  check.
- **Key validity and revocation apply at build time.** A key that is revoked
  after the image was built does not stop a Pod. Stop using the image digest.
  A builder that passes `--installed-digest` rebuilds an already installed
  package after its key's validity window ended, as `fetch-https` allows.
- **SBOM and provenance are enforced at build time only.**
- **The remaining checks are consistency checks.** `run` and `serve-ui` still
  compare the plugin manifest with `package.manifestSHA256`, the executable and
  UI assets with the manifest and the receipt with the package, and the
  executable still runs from a sealed in-memory copy. Launcher, receipt and
  package come from the same image, so this is no independent gate, and the
  trust state the plugin sees is the image builder's statement. `trust.mode`
  only states which receipt the Pod accepts.
- **A launcher fix needs new plugin images.** The launcher is part of each
  plugin image and can no longer be pinned or patched on its own.

## Operator inputs

```yaml
plugin:
  id: dev.example.plugin
  version: 1.0.0
package:
  transport: image
  manifestSHA256: "<approved plugin-manifest hash, 64 lowercase hex>"
trust:
  mode: managed-key-no-tlog
images:
  runtime: registry.example/plugins/example@sha256:<image index digest>
  pullSecrets:
    - name: plugin-image-reader
```

The chart refuses values that belong to a fetched package: `package.reference`,
`package.https.*`, `package.installedDigest`, `package.attestations.*`,
`package.registryConfigSecret.name`, `package.registryCASecret.name`,
`trust.bootstrapSecret.name` and `trust.signatureBundleSecret.name` must be
empty, `package.plainHTTP` false and `networkPolicy.registryMirrors` empty.
`images.oras` and `images.cosign` are not used.

Compared with the `https` transport the Pod needs no package reader Secret, no
transport CA Secret, no publisher trust Secret and no registry egress in the
NetworkPolicy; the kubelet pulls the image. Runtime and migration Pods keep a
16 MiB temporary volume and no package volume, so `packageVolume.sizeLimit` is
not used.

## Switching an installation

Build the image from the package the installation already runs. The plugin
then reports the same package hash and migration generation, Core's
installation record stays valid, and no migration phase is needed. Switch the
values and run `helm upgrade`; `helm rollback` returns to the fetched package.
