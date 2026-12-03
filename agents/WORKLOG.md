# Work log

## Source-correct first-package bootstrap preparation

Keep image and chart source identities and non-release bootstrap tags separate.
Preserve the existing image provenance when only chart/docs change. Document
offline Helm-format OCI staging, exact archive/config/layer readbacks and named
source descriptor checks before the separately approved public copies.

Local Helm packaging/lint, 35 relevant Python tests, strict complete artifact
scanning and four real ORAS local-layout copies passed. Both named and
digest-only local copies preserved root media types and complete referenced
graphs; the runbook uses verified named sources. No registry destination,
hosted producer, signature or public artifact was qualified by these local tests.
No runtime application, image-build input, chart template or publisher changed.
See Decisions and Learnings for the evidence and permission boundaries.

## Native chart platform minimum and offline metadata

Add the Kubernetes 1.30 chart metadata constraint and an unconditional template
guard, retaining preStop-delay disabling only as an optional behavior on supported
clusters. Update the operator README and values. New real Helm tests prove 1.29
refusal with delay zero, independent template refusal without metadata, and
identical 1.30/1.35 workload rendering. The supported 1.35 render also matches
the predecessor chart byte-for-byte.

The new field exposed an inaccurate offline-bundle scalar conversion. Replace
that flat conversion with a standard-library helper that decodes Helm's quoted
strings and rejects malformed, duplicate, nested, tag and alias forms. Actual
packaged Helm metadata is compared with the exact OCI config. Keep Python in
the bundle producer's prerequisite checks. No runtime application or image
input changed. See Decisions and Learnings.

Root independently passed chart-config3, Kubernetes-boundary3, host-alias4 and
registry-CA7 tests, including actual pinned ORAS loopback TLS; Helm lint,
ShellCheck, Bash and whitespace checks passed. Full source/consumer qualification
is separate and not claimed from these targeted passes.

## Registry mirror TLS CA

Added chart values/schema, init-only mounts and TLS flags, operator documentation,
and seven focused tests wired into the existing check script. The tests render
real Helm resources and use real ORAS 1.3.4 against a loopback HTTPS OCI registry
for package, attestation and blob fetches, including wrong CA and hostname
refusal before HTTP. No application image build or cluster operation is part of
this increment. See [decisions](DECISIONS.md) and [learnings](LEARNINGS.md).

Validation: `python3 -I -B scripts/registry-ca-test.py -v`, Helm lint, Bash syntax,
ShellCheck, whitespace checks and the unchanged strict source scanner. Three
no-CA baseline renders (managed runtime, plain HTTP and migration) remain
byte-identical to the previous chart. The test environment must supply pinned ORAS
1.3.4, Helm and OpenSSL; missing tools fail, never skip. The existing complete
`scripts/check.sh` also performs Linux execution and image-backed tests; those
remain separate qualification, not a claim of this chart-only test run.
Application/build inputs are unchanged, but release archives and chart content
change. Runtime builds embed the source revision and use its commit time; old
images are not evidence for a new revision.

## HTTPS package transport (local preparation)

Added a standard-library HTTPS fetch command, strict bounded plugin-only tar
handling and reuse of the existing OCI graph/publisher verifier. Added an
explicit HTTPS Helm path shared by runtime and migration, preserving publisher,
independent Cosign and package validation gates. Reader credentials and public
CA roots reach only fetch init; original OCI remains the default. Documented the
operator inputs and new storage requirements in `docs/https-delivery.md`. See
[decisions](DECISIONS.md) and [learnings](LEARNINGS.md).

Local validation includes real TLS Basic/redirect and tamper/closure/policy
negatives, old bundle regressions, Go race tests and vet, actual Helm rendering,
release content contracts, and sealed Linux arm64 plus emulated amd64 transport
and bundle tests. An actual publisher-generated public fixture was downloaded
through TLS and accepted using its separate original bootstrap and release pins.
No production publication or cluster installation is established by these tests.
The existing ORAS TLS regression fixture requires pinned ORAS 1.3.4; the host's
1.3.6 fails that guard. Its Helm-only tests pass; do not call the ORAS portion
qualified without the required binary. Full image/cluster qualification remains
separate. The macOS test harness needs modern Bash for its empty-array expansion.

Prepared the 0.1.2 release source metadata and notes locally: chart version and
appVersion, CI build version, and the chart/offline-bundle expectations now agree.
Historical 0.1.1 layer compatibility and third-party disposition documents stay
historical. There is no separate embedded runtime SemVer constant; the release
builder's approved version controls native archive names, Helm packaging and
release.json. Release notes are review input, not publication authorization.

## Runtime 0.1.3 preparation

Prepared 0.1.3 source metadata, chart/appVersion, current CI build version, real
Helm metadata and offline bundle expectations, plus release notes for explicit
zero replicas. The runtime application implementation and dependencies are unchanged.
Public main and the peeled 0.1.2 tag share the same base as the zero-replica fix;
0.1.3 publication remains separate from this local preparation. See Decisions
and Learnings for version-consumer and immutable-artifact boundaries.

The original Go 1.26.10 security check found GO-2026-6859, fixed in 1.26.11.
Updated both workflow compiler versions, release compiler and SPDX expectation
to 1.26.11 before expensive qualification. The original failure remains retained
in the external release evidence. No product dependency or security gate changed.

The full local check reached its normal success footer after host race/vet,
both-architecture vet, sealed Linux execution, TLS, Helm and package checks.
A daemon restart lost the outer exit receipt; the exact completed log and honest
recovery receipt are retained outside the repository. No full check was replayed.
Current compiler-selection readback confirms Go 1.26.11 through the Go launcher.
The unchanged hosted release workflow must still qualify both native Linux
architectures, complete installation paths and original release artifacts.

## Plugin image transport (local preparation)

Pinned the order "refuse stale output, load trust, then obtain the archive" with
a test, moved the shared archive sequence of `fetch-https` into one function and
added `unpack-archive` for a local archive. Added the `image` transport to the
chart for Deployment and migration Job, with schema rules, a render test and
[image delivery](../docs/image-delivery.md). The normal check and the kind
development lifecycle pass; `oci` and `https` renders are unchanged apart from
the notes text, which now names the HTTPS package digest.
`scripts/build-plugin-image.sh` builds a plugin image from a published archive
after every gate, and `scripts/plugin-image-test.sh` builds one from a signed
probe package, runs it without a package mount and checks that a foreign
publisher or a changed archive builds nothing. CI runs that test after the
init chain. The `fetch-https` error texts no longer say HTTPS; mention that in
the release notes.

## Runtime 0.2.0 preparation

Prepared 0.2.0 source metadata, chart and appVersion, the CI build version and
the release notes for the image transport, `unpack-archive`, the image build
script and the chart's `global` and `nameOverride` values. Every CI step ran
locally at the candidate commit before the branch was pushed. Publication
remains separate from this preparation.

## Licence trust in the plugin manifest (local preparation)

Shared the plugin manifest rewrite of the launcher tests in one helper, in its
own commit. The manifest's entitlement accepts `trust`, a JSON object of at
most 64 KiB in a package that requires a licence; the launcher refuses
anything else there and never interprets the document. Receipt format and
reported digest are unchanged. Tests cover acceptance, the three refusals,
the size boundary and the reported digest of the exact bytes with trust; each
failed on a matching production mutation before it was kept. See Decisions
and Learnings.

Docs: the README gains "What a plugin brings", the package and chart contents
a plugin needs (facts from the runtime chart, its tests and the CLI's chart
contract), describes `entitlement.trust` in the package format and rewrites
the trust paragraph: the launcher now carries a public trust document it does
not use. Image delivery names the runtime a trust-bearing package needs.
Release notes for 0.3.0 are written; versions stay for the release tooling.
