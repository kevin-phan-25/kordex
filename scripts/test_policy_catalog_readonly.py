import unittest
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


class ReadOnlyPolicyCatalogContractTests(unittest.TestCase):
    def test_agent_collects_catalog_and_capabilities_outside_execution_gate(self):
        source = (ROOT / "agent/cmd/kordex-agent/main.go").read_text()
        catalog_reader = re.search(r"PolicyReader:\s*dynamicClient\.Resource\(inventory\.MaintenancePoliciesGVR\)", source).start()
        capability_reader = re.search(
            r"OperatorLease:\s*kube\.CoordinationV1\(\)\.Leases\(namespace\)",
            source,
        ).start()
        execution_gate = source.index("if maintenanceDeliveryEnabled {")
        self.assertLess(catalog_reader, execution_gate)
        self.assertLess(capability_reader, execution_gate)

    def test_helm_read_access_is_unconditional_and_mutation_is_opt_in(self):
        source = (ROOT / "deployments/helm/kordex-agent/templates/rbac.yaml").read_text()
        gate = source.index("{{- if .Values.maintenance.enabled }}")
        policy_rule = source.index("resources: [maintenancepolicies]")
        lease_rule = source.index("resourceNames: [kordex-operator-capabilities]")
        mutation_rule = source.index("resources: [nodemaintenances]", gate)
        mutation_verbs = source.index("verbs: [create, patch]", gate)
        self.assertLess(policy_rule, gate)
        self.assertLess(lease_rule, gate)
        self.assertGreater(mutation_rule, gate)
        self.assertGreater(mutation_verbs, gate)
        self.assertEqual(source.count("resources: [maintenancepolicies]"), 1)

    def test_kustomize_base_observes_but_optional_component_only_mutates(self):
        base = (ROOT / "deployments/kustomize/components/agent/rbac.yaml").read_text()
        component = (ROOT / "deployments/kustomize/components/agent-maintenance/kustomization.yaml").read_text()
        self.assertIn("resources: [maintenancepolicies]", base)
        self.assertIn("verbs: [get, list]", base)
        self.assertIn("resourceNames: [kordex-operator-capabilities]", base)
        self.assertIn("verbs: [get]", base)
        self.assertIn("resources: [nodemaintenances]", component)
        self.assertIn("verbs: [create, patch]", component)
        self.assertNotIn("resources: [maintenancepolicies]", component)
        self.assertNotIn("kordex-operator-capabilities", component)
        self.assertNotIn("verbs: [create, patch]", base)


if __name__ == "__main__":
    unittest.main()
