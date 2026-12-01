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


def render(*args, release="probe"):
    return subprocess.run(
        ["helm", "template", release, str(CHART), "--namespace=plugins", "--kube-version=1.35.0",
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
    def test_database_peer_defaults_to_the_postgres_instances_of_the_release_namespace(self):
        default = render("--set=migration.enabled=true")
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertEqual(len(policies(default.stdout)), 2)
        for policy in policies(default.stdout):
            self.assertNotIn("namespaceSelector", peer(policy, "cnpg.io/podRole: instance"))

    def test_a_named_database_peer_replaces_the_default(self):
        named = render("--set=migration.enabled=true",
                       r"--set-string=networkPolicy.database.namespaceSelector.kubernetes\.io/metadata\.name=databases",
                       r"--set-string=networkPolicy.database.podSelector.app=postgres")
        self.assertEqual(named.returncode, 0, named.stderr)
        for policy in policies(named.stdout):
            database = peer(policy, "app: postgres")
            self.assertIn("kubernetes.io/metadata.name: databases", database)
            self.assertNotIn("cnpg.io", database)

    def test_own_ui_gateway_admits_its_proxy_on_the_ui_port(self):
        derived = render(*UI_GATEWAY)
        self.assertEqual(derived.returncode, 0, derived.stderr)
        gateway = re.search(r"^kind: Gateway\nmetadata:\n  name: (\S+)$", derived.stdout, re.M).group(1)
        rule = peer(policies(derived.stdout)[0], "port: 8081")
        self.assertIn("kubernetes.io/metadata.name: envoy-gateway-system", rule)
        self.assertIn('gateway.envoyproxy.io/owning-gateway-namespace: "plugins"', rule)
        self.assertIn(f'gateway.envoyproxy.io/owning-gateway-name: "{gateway}"', rule)

    def test_a_named_ui_gateway_peer_replaces_the_derived_one(self):
        merged = render(*UI_GATEWAY,
                        r"--set-string=networkPolicy.uiGateway.namespaceSelector.kubernetes\.io/metadata\.name=gateways",
                        r"--set-string=networkPolicy.uiGateway.podSelector.gateway\.envoyproxy\.io/owning-gatewayclass=envoy-gateway")
        self.assertEqual(merged.returncode, 0, merged.stderr)
        rule = peer(policies(merged.stdout)[0], "port: 8081")
        self.assertIn("kubernetes.io/metadata.name: gateways", rule)
        self.assertIn("gateway.envoyproxy.io/owning-gatewayclass: envoy-gateway", rule)
        self.assertNotIn("owning-gateway-name", rule)

    def test_a_gateway_name_too_long_for_a_label_is_refused_unless_the_peer_is_named(self):
        release = "r" * 53
        refused = render(*UI_GATEWAY, release=release)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("longer than 63 characters", refused.stderr)
        named = render(*UI_GATEWAY, release=release,
                       *[r"--set-string=networkPolicy.uiGateway.podSelector.gateway\.envoyproxy\.io/owning-gatewayclass=envoy-gateway"])
        self.assertEqual(named.returncode, 0, named.stderr)

    def test_ui_behind_a_foreign_gateway_needs_an_explicit_peer(self):
        refused = render(*UI)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("networkPolicy.additionalIngress", refused.stderr)
        own = render(*UI, '--set-json=networkPolicy.additionalIngress=[{"from":[{"podSelector":{"matchLabels":{"app":"gateway"}}}],"ports":[{"port":8081}]}]')
        self.assertEqual(own.returncode, 0, own.stderr)
        self.assertNotIn("envoy-gateway-system", peer(policies(own.stdout)[0], "port: 8081"))
        self.assertNotIn("owning-gateway-namespace: \"plugins\"", own.stdout)


if __name__ == "__main__":
    unittest.main()
