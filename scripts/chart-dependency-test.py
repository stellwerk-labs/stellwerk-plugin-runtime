#!/usr/bin/env python3
"""Render the chart as an aliased dependency of another chart, as a plugin chart uses it."""

from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "charts/native-plugin-runtime"


class ChartDependencyTests(unittest.TestCase):
    def test_a_parent_chart_configures_the_runtime_under_its_alias(self):
        version = re.search(r"^version: (\S+)$", (CHART / "Chart.yaml").read_text(encoding="utf-8"), re.M).group(1)
        with tempfile.TemporaryDirectory(prefix="runtime-chart-dependency-") as directory:
            parent = Path(directory)
            (parent / "Chart.yaml").write_text(
                "apiVersion: v2\nname: plugin\nversion: 1.0.0\ndependencies:\n"
                f"  - name: native-plugin-runtime\n    alias: runtime\n    version: {version}\n"
                f"    repository: file://{CHART}\n", encoding="utf-8")
            (parent / "values.yaml").write_text(
                "runtime:\n  enabled: true\n  plugin: {id: dev.stellwerk.native-probe, version: 1.0.0}\n"
                "  trust: {mode: managed-key-no-tlog}\n"
                f"  package: {{transport: image, manifestSHA256: {'a' * 64}}}\n"
                f"  images: {{runtime: 'registry.invalid/plugin@sha256:{'b' * 64}'}}\n", encoding="utf-8")
            subprocess.run(["helm", "dependency", "build", str(parent)], capture_output=True, text=True, timeout=60, check=True)
            result = subprocess.run(["helm", "template", "probe", str(parent)], capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(re.findall(r"^kind: (\w+)$", result.stdout, re.M)),
                         {"Deployment", "NetworkPolicy", "Service", "ServiceAccount"})
        self.assertEqual(set(re.findall(r"^  name: (\S+)$", result.stdout, re.M)), {"probe-runtime"})

    def test_a_name_override_keeps_the_resource_names_of_an_existing_installation(self):
        result = subprocess.run(
            ["helm", "template", "probe", str(CHART), "--set=enabled=true", "--set-string=nameOverride=plugin",
             "--set-string=plugin.id=dev.stellwerk.native-probe", "--set-string=plugin.version=1.0.0",
             "--set-string=trust.mode=managed-key-no-tlog", "--set-string=package.transport=image",
             "--set-string=package.manifestSHA256=" + "a" * 64,
             "--set-string=images.runtime=registry.invalid/plugin@sha256:" + "b" * 64],
            capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(set(re.findall(r"^  name: (\S+)$", result.stdout, re.M)), {"probe-plugin"})
        self.assertIn("app.kubernetes.io/name: plugin\n", result.stdout)


if __name__ == "__main__":
    unittest.main()
