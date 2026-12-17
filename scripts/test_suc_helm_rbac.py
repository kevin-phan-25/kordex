#!/usr/bin/env python3
"""Guard the optional SUC Helm profile's rendered least-privilege contract."""

from __future__ import annotations

import os
import pathlib
import subprocess
import unittest

import yaml


ROOT = pathlib.Path(__file__).resolve().parents[1]
CHART = ROOT / "integrations/system-upgrade-controller/v0.20.2/chart"
DIGEST = "sha256:" + "a" * 64
HELM = os.environ.get("HELM", "helm")


def render(*overrides: str) -> list[dict]:
    command = [
        HELM,
        "template",
        "kordex-suc-test",
        str(CHART),
        "--namespace",
        "system-upgrade",
        "--set-string",
        f"image.digest={DIGEST}",
        *overrides,
    ]
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    if result.returncode:
        raise AssertionError(
            f"Helm render failed ({result.returncode}): {result.stderr.strip()}"
        )
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def reject(*overrides: str) -> None:
    command = [
        HELM,
        "template",
        "kordex-suc-test",
        str(CHART),
        "--namespace",
        "system-upgrade",
        "--set-string",
        f"image.digest={DIGEST}",
        *overrides,
    ]
    result = subprocess.run(command, text=True, capture_output=True, check=False)
    if result.returncode == 0:
        raise AssertionError(f"Helm accepted an unsafe SUC profile: {overrides!r}")


def rule_key(rule: dict) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    return (
        tuple(sorted(rule.get("apiGroups", [""]))),
        tuple(sorted(rule.get("resources", []))),
        tuple(sorted(rule.get("verbs", []))),
        tuple(sorted(rule.get("resourceNames", []))),
    )


class SUCHelmRBACContractTests(unittest.TestCase):
    def test_controller_and_rbac_are_absent_by_default(self) -> None:
        resources = render()
        kinds = {(item.get("apiVersion"), item.get("kind")) for item in resources}
        self.assertNotIn(("apps/v1", "Deployment"), kinds)
        self.assertNotIn(("rbac.authorization.k8s.io/v1", "ClusterRole"), kinds)
        self.assertNotIn(("rbac.authorization.k8s.io/v1", "ClusterRoleBinding"), kinds)
        self.assertNotIn(("rbac.authorization.k8s.io/v1", "Role"), kinds)
        self.assertNotIn(("rbac.authorization.k8s.io/v1", "RoleBinding"), kinds)

    def test_enabled_profile_has_only_the_reviewed_permissions(self) -> None:
        resources = render("--set", "enabled=true")
        by_kind: dict[str, list[dict]] = {}
        for item in resources:
            by_kind.setdefault(item.get("kind", ""), []).append(item)

        self.assertEqual(len(by_kind.get("ClusterRole", [])), 1)
        self.assertEqual(len(by_kind.get("ClusterRoleBinding", [])), 1)
        self.assertEqual(len(by_kind.get("Role", [])), 1)
        self.assertEqual(len(by_kind.get("RoleBinding", [])), 1)
        self.assertEqual(len(by_kind.get("ServiceAccount", [])), 1)
        self.assertEqual(len(by_kind.get("Deployment", [])), 1)

        cluster_role = by_kind["ClusterRole"][0]
        self.assertEqual(
            {rule_key(rule) for rule in cluster_role["rules"]},
            {
                (("",), ("nodes",), ("get", "list", "update", "watch"), ()),
                (("",), ("namespaces",), ("get",), ("kube-system",)),
            },
        )

        role = by_kind["Role"][0]
        self.assertEqual(role["metadata"]["namespace"], "system-upgrade")
        self.assertEqual(
            {rule_key(rule) for rule in role["rules"]},
            {
                (("upgrade.cattle.io",), ("plans",), ("get", "list", "watch"), ()),
                (("upgrade.cattle.io",), ("plans/status",), ("get", "patch", "update"), ()),
                (("batch",), ("jobs",), ("create", "delete", "get", "list", "patch", "update", "watch"), ()),
                (("",), ("events",), ("create", "patch"), ()),
                (("",), ("secrets",), ("get", "list", "watch"), ()),
            },
        )

        forbidden_permissions = {
            "pods",
            "pods/eviction",
            "customresourcedefinitions",
            "leases",
        }
        all_rules = [
            rule
            for obj in resources
            if obj.get("kind") in {"Role", "ClusterRole"}
            for rule in obj.get("rules", [])
        ]
        for rule in all_rules:
            self.assertFalse(forbidden_permissions.intersection(rule.get("resources", [])))
        self.assertFalse(
            any(
                obj.get("kind") == "ClusterRole"
                and "system-upgrade-drainer" in obj.get("metadata", {}).get("name", "")
                for obj in resources
            )
        )

        binding = by_kind["ClusterRoleBinding"][0]
        self.assertEqual(
            binding["subjects"],
            [{"kind": "ServiceAccount", "name": "system-upgrade", "namespace": "system-upgrade"}],
        )
        deployment = by_kind["Deployment"][0]
        self.assertEqual(deployment["spec"]["replicas"], 1)
        template = deployment["spec"]["template"]["spec"]
        self.assertEqual(template["serviceAccountName"], "system-upgrade")
        container = template["containers"][0]
        env = {item["name"]: item.get("value") for item in container.get("env", [])}
        self.assertEqual(env.get("SYSTEM_UPGRADE_CONTROLLER_LEADER_ELECT"), "false")
        self.assertEqual(env.get("ALLOW_USER_DEFINED_SECURITY_CONTEXT"), "false")
        self.assertEqual(container["image"], f"rancher/system-upgrade-controller@{DIGEST}")
        self.assertNotIn("envFrom", container)

    def test_invalid_digest_namespace_and_replica_count_fail_closed(self) -> None:
        reject("--set", "enabled=true", "--set-string", "image.digest=latest")
        reject("--set", "enabled=true", "--set", "replicaCount=2")
        command = [
            HELM,
            "template",
            "kordex-suc-test",
            str(CHART),
            "--namespace",
            "default",
            "--set",
            "enabled=true",
            "--set-string",
            f"image.digest={DIGEST}",
        ]
        result = subprocess.run(command, text=True, capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0, "SUC must reject a non-dedicated namespace")


if __name__ == "__main__":
    unittest.main()
