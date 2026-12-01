#!/usr/bin/env python3
"""Real Helm contracts of the NetworkPolicy peers the chart derives, without a cluster."""

from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent.parent
CHART = ROOT / "charts/native-plugin-runtime"
UI = ["--set=ui.enabled=true", "--set-string=ui.consoleOrigin=https://console.example.com"]
UI_GATEWAY = UI + ["--set=ui.gateway.enabled=true", "--set-string=ui.gateway.className=envoy-gateway",
                   "--set-string=ui.gateway.hostname=plugin.example.net",
                   "--set-string=ui.gateway.certificateSecretName=plugin-ui-tls"]


def render(*args):
    return subprocess.run(
        ["helm", "template", "probe", str(CHART), "--namespace=plugins", "--kube-version=1.35.0",
         "--set=enabled=true", "--set-string=trust.mode=development-untrusted",
         "--set-string=plugin.id=dev.stellwerk.native-probe", "--set-string=plugin.version=1.0.0",
         "--set-string=package.reference=registry.invalid/native-probe@sha256:" + "a" * 64,
         "--set-string=package.manifestSHA256=" + "a" * 64,
         "--set-string=images.runtime=registry.invalid/runtime@sha256:" + "b" * 64,
         "--set-string=images.oras=registry.invalid/oras@sha256:" + "c" * 64,
         "--set-string=migration.profileSecret.name=migration-profile",
         "--set-string=migration.databaseSecret.name=migration-database", *args],
        capture_output=True, text=True, timeout=20)


def policies(rendered):
    return [doc for doc in rendered.split("\n---") if re.search(r"^kind: NetworkPolicy$", doc, re.M)]


def peer(policy, label):
    """The peer (one `- to:` or `- from:` list item) that carries the label."""
    return next(item for item in re.split(r"\n    - (?:to|from):", policy) if label in item)


class NetworkPeerTests(unittest.TestCase):
    def test_database_peer_is_in_the_release_namespace_unless_one_is_named(self):
        default = render("--set=migration.enabled=true")
        named = render("--set=migration.enabled=true",
                       r"--set-string=networkPolicy.database.namespaceSelector.kubernetes\.io/metadata\.name=databases")
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(named.returncode, 0, named.stderr)
        self.assertEqual(len(policies(default.stdout)), 2)
        for policy in policies(default.stdout):
            self.assertNotIn("namespaceSelector", peer(policy, "cnpg.io/podRole: instance"))
        for policy in policies(named.stdout):
            self.assertIn("kubernetes.io/metadata.name: databases", peer(policy, "cnpg.io/podRole: instance"))

    def test_own_ui_gateway_admits_its_proxy_on_the_ui_port(self):
        derived = render(*UI_GATEWAY)
        self.assertEqual(derived.returncode, 0, derived.stderr)
        rule = peer(policies(derived.stdout)[0], "port: 8081")
        self.assertIn("kubernetes.io/metadata.name: envoy-gateway-system", rule)
        self.assertIn('gateway.envoyproxy.io/owning-gateway-namespace: "plugins"', rule)
        self.assertIn('gateway.envoyproxy.io/owning-gateway-name: "probe-native-plugin-runtime-ui"', rule)
        self.assertIn("port: 8081", rule)

        merged = render(*UI_GATEWAY, r"--set-string=networkPolicy.uiGateway.podSelector.gateway\.envoyproxy\.io/owning-gatewayclass=envoy-gateway")
        self.assertEqual(merged.returncode, 0, merged.stderr)
        rule = peer(policies(merged.stdout)[0], "port: 8081")
        self.assertIn("gateway.envoyproxy.io/owning-gatewayclass: envoy-gateway", rule)
        self.assertNotIn("owning-gateway-name", rule)

    def test_ui_behind_a_foreign_gateway_needs_an_explicit_peer(self):
        refused = render(*UI)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("networkPolicy.additionalIngress", refused.stderr)
        self.assertNotIn("port: 8081", policies(render().stdout)[0])


if __name__ == "__main__":
    unittest.main()
