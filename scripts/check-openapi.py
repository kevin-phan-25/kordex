#!/usr/bin/env python3
"""Dependency-free sanity check; not a complete OpenAPI validator."""
import json
from pathlib import Path
spec = json.loads(Path('api/openapi/v1.json').read_text())
assert spec['openapi'] == '3.0.3'
identifiers = set()
def visit(value):
    if isinstance(value, dict):
        if '$ref' in value:
            target = spec
            assert value['$ref'].startswith('#/')
            for part in value['$ref'][2:].split('/'):
                target = target[part]
        for child in value.values():
            visit(child)
    elif isinstance(value, list):
        for child in value:
            visit(child)
visit(spec)
for path, item in spec['paths'].items():
    for method, operation in item.items():
        if method == 'parameters':
            continue
        operation_id = operation.get('operationId')
        assert isinstance(operation_id, str) and operation_id, f'{method.upper()} {path} is missing operationId'
        assert operation_id not in identifiers, f'duplicate operationId: {operation_id}'
        identifiers.add(operation_id)
        assert operation['responses']
        if path.startswith('/v1/organizations'):
            assert operation['security'] == [{'bootstrapBearer': []}, {'oidcBearer': []}]
            assert '401' in operation['responses']
        if path == '/v1/session/revoke':
            assert method == 'post'
            assert operation['security'] == [{'oidcBearer': []}]
            assert {'204', '401', '503'} <= set(operation['responses'])
        if path == '/v1/organizations/{organizationID}/operations':
            assert method == 'get'
            phase = next(parameter for parameter in operation['parameters'] if parameter['name'] == 'phase')
            assert phase['required'] is True
            assert set(phase['schema']['enum']) == {'Blocked', 'RecoveryRequired', 'Failed'}
assert len(identifiers) == 92
cancel_tokens = spec['paths']['/v1/organizations/{organizationID}/clusters/{clusterID}/enrollment-tokens/cancel']
assert cancel_tokens['post']['x-kordex-role'] == 'operator'
abandon = spec['paths']['/v1/organizations/{organizationID}/clusters/{clusterID}/abandon']
assert abandon['post']['x-kordex-role'] == 'administrator'
assert spec['components']['schemas']['Cluster']['properties']['registrationAbandonedAt']['nullable'] is True
retirement = spec['paths']['/v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements']
assert retirement['post']['x-kordex-role'] == 'administrator'
assert retirement['post']['requestBody']['content']['application/json']['schema']['$ref'] == '#/components/schemas/RegistrationRetirementRequest'
retirement_item = '/v1/organizations/{organizationID}/clusters/{clusterID}/registration-retirements/{retirementID}'
assert spec['paths'][retirement_item+'/approve']['post']['x-kordex-role'] == 'approver'
assert spec['paths'][retirement_item+'/reject']['post']['x-kordex-role'] == 'approver'
assert spec['paths'][retirement_item+'/approve']['post']['requestBody']['required'] is True
assert spec['paths'][retirement_item+'/approve']['post']['requestBody']['content']['application/json']['schema']['type'] == 'object'
assert spec['components']['schemas']['Cluster']['properties']['registrationRetiredAt']['type'] == 'string'
assert spec['components']['schemas']['Cluster']['properties']['registrationRetiredAt']['format'] == 'date-time'
assert spec['components']['schemas']['Cluster']['properties']['registrationRetiredAt']['nullable'] is True
assert spec['components']['schemas']['RegistrationRetirement']['properties']['state']['enum'] == ['PendingApproval', 'Retired', 'Rejected']
recovery_keys = '/v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-keys'
recovery_rotations = '/v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-operator-key-rotations'
rotation_item = recovery_rotations + '/{rotationID}'
assert spec['paths'][recovery_keys]['get']['x-kordex-role'] == 'viewer'
assert spec['paths'][recovery_keys]['get']['responses']['200']['content']['application/json']['schema']['properties']['items']['items']['$ref'] == '#/components/schemas/RecoveryOperatorKeyRecord'
assert spec['paths'][recovery_rotations]['post']['x-kordex-role'] == 'administrator'
assert spec['paths'][recovery_rotations]['post']['requestBody']['content']['application/json']['schema']['required'] == ['publicKeyPem', 'proofOfPossessionSignature', 'reason']
assert spec['paths'][rotation_item + '/approve']['post']['x-kordex-role'] == 'administrator'
assert spec['paths'][rotation_item + '/approve']['post']['responses']['200']['content']['application/json']['schema']['$ref'] == '#/components/schemas/RecoveryOperatorKeyRotation'
assert spec['paths'][rotation_item + '/reject']['post']['x-kordex-role'] == 'administrator'
assert spec['paths'][rotation_item + '/reject']['post']['responses']['200']['content']['application/json']['schema']['type'] == 'object'
operation_schema = spec['components']['schemas']['NodeOperation']
assert operation_schema['properties']['evidence']['$ref'] == '#/components/schemas/OperationEvidence'
status_schema = operation_schema['properties']['status']
assert status_schema['properties']['upgradeCheckpoint']['$ref'] == '#/components/schemas/UpgradeCheckpoint'
assert status_schema['properties']['providerUpgradeCheckpoint']['$ref'] == '#/components/schemas/ProviderUpgradeCheckpoint'
assert {'Preflighting', 'Executing', 'Rebooting'} <= set(operation_schema['properties']['phase']['enum'])
assert spec['components']['schemas']['Report']['properties']['clusterCapabilities']['allOf'][0]['$ref'] == '#/components/schemas/ClusterCapabilities'
assert spec['components']['schemas']['Cluster']['properties']['capabilities']['allOf'][0]['$ref'] == '#/components/schemas/ClusterCapabilities'
assert spec['components']['schemas']['Cluster']['properties']['compatibility']['allOf'][0]['$ref'] == '#/components/schemas/ClusterCompatibility'
assert set(spec['components']['schemas']['ClusterCapabilities']['required']) == {'observedAt', 'cniHints', 'csiDrivers', 'storageProvisioners', 'admissionAPIs', 'podSecurityNamespaceLabels'}
assert set(spec['components']['schemas']['ClusterCompatibility']['properties']['status']['enum']) == {'Unknown', 'MixedSignals', 'Unqualified'}
assert set(spec['components']['schemas']['ClusterCompatibility']['required']) == {'status', 'distributionHints', 'nodeCount', 'distinctOSImages', 'distinctArchitectures', 'reasonCodes'}
catalog_capabilities = spec['paths']['/v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-policies']['get']['responses']['200']['content']['application/json']['schema']['properties']['operatorCapabilities']
assert set(catalog_capabilities['required']) == {'observedAt', 'nodeMaintenance', 'hostUpgrades', 'gkeNodePoolUpgrade', 'k3sUpgrade'}
policy_items = spec['paths']['/v1/organizations/{organizationID}/clusters/{clusterID}/maintenance-policies']['get']['responses']['200']['content']['application/json']['schema']['properties']['items']['items']
allowed_actions = policy_items['properties']['allowedActions']['items']['enum']
assert len(allowed_actions) == len(set(allowed_actions)), 'maintenance action enum contains duplicates'
assert set(allowed_actions) == {'ValidateOnly', 'DrainAndVerify', 'UpgradePackages', 'UpgradeNodePool', 'UpgradeK3s'}
request_actions = spec['components']['schemas']['MaintenanceRequest']['properties']['action']['enum']
assert len(request_actions) == len(set(request_actions)), 'maintenance request action enum contains duplicates'
assert set(request_actions) == set(allowed_actions)
assert {'k3sUpgrade', 'k3sUpgradePlanDigest', 'k3sUpgradePlanInvalid'} <= set(policy_items['properties'])
k3s_policy = policy_items['properties']['k3sUpgrade']
assert k3s_policy['properties']['schemaVersion']['enum'] == [1, 2]
assert 'ghcr\\.io/k3s-io/k3s-upgrade' in k3s_policy['properties']['upstreamImage']['pattern']
assert 'k3s-upgrade:' in k3s_policy['properties']['upgradeImage']['pattern']
assert '@sha256:' in k3s_policy['properties']['upgradeImage']['pattern']
assert policy_items['properties']['allowedActions']['minItems'] == 1 and policy_items['properties']['allowedActions']['uniqueItems'] is True
inventory_filters = {parameter['name'] for parameter in spec['paths']['/v1/organizations/{organizationID}/nodes']['get']['parameters']}
assert 'nodeUid' in inventory_filters and 'clusterId' in inventory_filters
workload_path = '/v1/organizations/{organizationID}/clusters/{clusterID}/workloads'
workload_operation = spec['paths'][workload_path]['get']
assert workload_operation['operationId'] == 'getClusterWorkloadInventory'
assert workload_operation['security'] == [{'bootstrapBearer': []}, {'oidcBearer': []}]
assert {'200', '401', '403', '404', '503'} <= set(workload_operation['responses'])
assert workload_operation['responses']['200']['content']['application/json']['schema']['$ref'] == '#/components/schemas/WorkloadInventorySnapshot'
snapshot_schema = spec['components']['schemas']['WorkloadInventorySnapshot']
assert set(snapshot_schema['required']) == {'observedAt', 'fresh'}
assert 'inventory' in snapshot_schema['properties'] and snapshot_schema['properties']['inventory']['nullable'] is True
inventory_schema = spec['components']['schemas']['ClusterWorkloadInventory']
event_operation = spec['paths']['/v1/organizations/{organizationID}/workloads/events']['get']
assert event_operation['operationId'] == 'listFleetWorkloadEvents'
assert event_operation['security'] == [{'bootstrapBearer': []}, {'oidcBearer': []}]
assert event_operation['responses']['200']['content']['application/json']['schema']['$ref'] == '#/components/schemas/FleetEventPage'
assert {'eventsState', 'eventsComplete', 'eventsObservedAt', 'eventsResourceVersion', 'events'} <= set(inventory_schema['properties'])
incident_operation = spec['paths']['/v1/organizations/{organizationID}/workloads/incidents']['get']
assert incident_operation['operationId'] == 'listFleetWorkloadIssueIncidents'
assert incident_operation['security'] == [{'bootstrapBearer': []}, {'oidcBearer': []}]
assert incident_operation['responses']['200']['content']['application/json']['schema']['$ref'] == '#/components/schemas/FleetIssueIncidentPage'
assert set(spec['components']['schemas']['FleetIssueIncident']['properties']['state']['enum']) == {'Active', 'Resolved', 'ResourceDeleted', 'Historical'}
assert incident_operation['parameters'][-1]['schema']['maximum'] == 50000
assert set(inventory_schema['properties']['state']['enum']) == {'Observed', 'Partial', 'Unknown'}
assert {'workloads', 'podDisruptionBudgets', 'persistentVolumes', 'persistentVolumeClaims', 'nodes'} <= set(inventory_schema['properties'])
assert 'fresh=false' in workload_operation['responses']['200']['description']
pod_logs = spec['paths']['/v1/agent/workload-logs/sync']['post']
assert pod_logs['security'] == [{'agentSignature': []}]
assert spec['components']['schemas']['PodLogRequest']['properties']['maxBytes']['maximum'] == 262144
print(f'Contract sanity checks passed ({len(identifiers)} operations, local refs, auth declarations).')

recovery_policy = spec['paths']['/v1/organizations/{organizationID}/recovery-policy']
assert recovery_policy['get']['x-kordex-role'] == 'viewer'
assert recovery_policy['put']['x-kordex-role'] == 'administrator'
assert recovery_policy['put']['x-kordex-requires-recent-oidc-step-up'] is True
policy_update_ref = recovery_policy['put']['requestBody']['content']['application/json']['schema']['$ref']
assert policy_update_ref == '#/components/schemas/RecoveryApprovalPolicyUpdate'
assert spec['components']['schemas']['RecoveryApprovalPolicyUpdate']['required'] == ['expectedMode', 'mode', 'reason']
assert spec['components']['schemas']['RecoveryApprovalPolicy']['properties']['mode']['enum'] == ['two_person', 'single_owner']

candidate_retirement = spec['paths']['/v1/organizations/{organizationID}/clusters/{clusterID}/registration-recovery-candidates/retire']['post']
assert candidate_retirement['x-kordex-role'] == 'operator'
assert candidate_retirement['x-kordex-requires-recent-oidc-step-up'] is True
assert candidate_retirement['requestBody']['content']['application/json']['schema']['required'] == ['reason']
assert candidate_retirement['responses']['200']['content']['application/json']['schema']['properties']['retiredCandidates']['minimum'] == 1
