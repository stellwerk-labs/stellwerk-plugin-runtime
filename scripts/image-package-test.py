#!/usr/bin/env python3
"""Render the chart for a plugin image: the package is part of images.runtime."""

from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "charts/native-plugin-runtime"
IMAGE = "registry.invalid/plugin@sha256:" + "b" * 64


class ImageChartTests(unittest.TestCase):
    def render(self, *overrides):
        values = {
            "enabled": "true", "plugin.id": "dev.stellwerk.native-probe", "plugin.version": "1.0.0",
            "trust.mode": "managed-key-no-tlog", "package.transport": "image",
            "package.manifestSHA256": "a" * 64, "images.runtime": IMAGE,
        }
        args = ["helm", "template", "probe", str(CHART)]
        for key, value in values.items():
            args += ["--set" if key == "enabled" else "--set-string", f"{key}={value}"]
        return subprocess.run(args + list(overrides), capture_output=True, text=True, timeout=20)

    def pods(self, *overrides):
        result = self.render(*overrides)
        self.assertEqual(result.returncode, 0, result.stderr)
        return {re.search(r"^kind: (\w+)$", doc, re.M).group(1): doc for doc in result.stdout.split("\n---")
                if re.search(r"^kind: (Deployment|Job)$", doc, re.M)}

    def test_pods_run_the_image_without_fetching_or_verifying_a_package(self):
        pods = self.pods(
            "--set=migration.enabled=true", "--set-string=migration.profileSecret.name=migration-profile",
            "--set-string=migration.databaseSecret.name=migration-database", "--set=workloadIdentity.enabled=true",
            "--set-string=installationId=00000000-0000-4000-8000-000000000001",
            "--set-string=workloadIdentity.gateway.url=https://api.example.test",
            "--set-string=workloadIdentity.audience=stellwerk-plugin:dev.stellwerk.native-probe",
            "--set=ui.enabled=true", "--set-string=ui.consoleOrigin=https://console.example.test",
            "--set=networkPolicy.enabled=false")
        self.assertEqual(set(pods), {"Deployment", "Job"})
        init = {kind: re.findall(r"^        - name: ([a-z-]+)$", pod.split("      initContainers:\n", 1)[1]
                                 .split("      containers:\n", 1)[0], re.M) for kind, pod in pods.items()}
        self.assertEqual(init, {"Deployment": ["core-token"], "Job": []})
        self.assertIn("        - name: ui\n", pods["Deployment"])
        for pod in pods.values():
            self.assertEqual(set(re.findall(r"^ +image: (.+)$", pod, re.M)), {f'"{IMAGE}"'})
            self.assertIn(f'stellwerk.dev/plugin-package: "{IMAGE}"', pod)
            for name in ("package", "verify", "trust", "signature-bundle", "attestations", "registry-config", "registry-ca"):
                self.assertNotIn(f"- name: {name}\n", pod)
            self.assertIn("sizeLimit: 16Mi", pod)

    def test_a_pod_without_workload_identity_has_no_init_container(self):
        deployment = self.pods()["Deployment"]
        init = deployment.split("      initContainers:\n", 1)[1].split("      containers:\n", 1)[0]
        self.assertEqual(init.strip(), "")

    def test_values_of_a_fetched_package_are_refused(self):
        for args in (
            ["--set-string=package.reference=registry.invalid/plugin@sha256:" + "1" * 64],
            ["--set-string=package.https.url=https://gitlab.example/plugin.tar"],
            ["--set-string=package.https.digest=sha256:" + "1" * 64],
            ["--set-string=package.installedDigest=sha256:" + "1" * 64],
            ["--set-string=package.attestations.sbom=sha256:" + "e" * 64],
            ["--set-string=package.registryConfigSecret.name=customer-reader"],
            ["--set-string=package.registryCASecret.name=public-ca"],
            ["--set-string=trust.bootstrapSecret.name=publisher-trust"],
            ["--set-string=trust.signatureBundleSecret.name=operator-signature"],
            ["--set-string=networkPolicy.registryMirrors[0].cidr=192.0.2.1/32", "--set=networkPolicy.registryMirrors[0].port=443"],
            ["--set-string=package.https.archiveSHA256=" + "d" * 64],
            ["--set-string=package.https.signatureDigest=sha256:" + "2" * 64],
            ["--set-string=package.https.redirectHosts[0]=objects.example"],
            ["--set-string=package.attestations.provenance=sha256:" + "f" * 64],
            ["--set=package.plainHTTP=true"],
        ):
            with self.subTest(args=args):
                result = self.render(*args)
                self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_an_unknown_transport_is_refused_without_schema_validation(self):
        result = self.render("--skip-schema-validation", "--set-string=package.transport=unknown")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("package.transport must be oci, https or image", result.stderr)

if __name__ == "__main__":
    unittest.main()
