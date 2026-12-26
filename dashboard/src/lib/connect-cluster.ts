import {assessPageCompleteness} from './inventory-completeness.ts'
import type {Cluster} from './types.ts'

export type ConnectMethod='helm'|'kustomize'
export type ConnectTarget={id:string}
export type InstallCommandInput={target:ConnectTarget;method:ConnectMethod;hubURL:string;repository:string;digest:string;caSecretName?:string;imagePullSecretName?:string;logsEnabled?:boolean}

export type ClusterRegistrationPollResult =
  | {kind: 'connected'; cluster: Cluster; pagesChecked: number}
  | {kind: 'pending_heartbeat'; cluster: Cluster; pagesChecked: number}
  | {kind: 'verification_incomplete'; pagesChecked: number; loadedCount: number; reason: 'directory_truncated' | 'malformed_response'}
  | {kind: 'not_found_complete'; pagesChecked: number; loadedCount: number}
  | {kind: 'unavailable'; pagesChecked: number; status?: number}

export const CLUSTER_POLL_PAGE_SIZE = 500
export const CLUSTER_POLL_MAX_PAGES = 4

export async function pollClusterRegistrationStatus(
  clusterId: string,
  fetchPage: (limit: number, offset: number) => Promise<{ok: boolean; status: number; payload?: unknown}>,
  options?: {pageSize?: number; maxPages?: number},
): Promise<ClusterRegistrationPollResult> {
  const pageSize = options?.pageSize ?? CLUSTER_POLL_PAGE_SIZE
  const maxPages = options?.maxPages ?? CLUSTER_POLL_MAX_PAGES
  let loadedCount = 0

  for (let pageIndex = 0; pageIndex < maxPages; pageIndex += 1) {
    const offset = pageIndex * pageSize
    let response: {ok: boolean; status: number; payload?: unknown}
    try {
      response = await fetchPage(pageSize, offset)
    } catch {
      return {kind: 'unavailable', pagesChecked: pageIndex + 1}
    }
    if (!response.ok) {
      return {kind: 'unavailable', pagesChecked: pageIndex + 1, status: response.status}
    }

    const completeness = assessPageCompleteness<Cluster>(response.payload, pageSize)
    if (completeness.malformed || completeness.contradictory) {
      return {
        kind: 'verification_incomplete',
        pagesChecked: pageIndex + 1,
        loadedCount,
        reason: 'malformed_response',
      }
    }
    if (
      response.payload &&
      typeof response.payload === 'object' &&
      'offset' in response.payload &&
      (response.payload as Record<string, unknown>).offset !== undefined &&
      completeness.offset !== offset
    ) {
      return {
        kind: 'verification_incomplete',
        pagesChecked: pageIndex + 1,
        loadedCount,
        reason: 'malformed_response',
      }
    }

    const items = (response.payload as {items: Cluster[]}).items
    loadedCount += items.length
    const match = items.find(item => item.id === clusterId)
    if (match) {
      if (match.connected && match.lastHeartbeatAt) {
        return {kind: 'connected', cluster: match, pagesChecked: pageIndex + 1}
      }
      return {kind: 'pending_heartbeat', cluster: match, pagesChecked: pageIndex + 1}
    }

    if (completeness.pageComplete) {
      return {kind: 'not_found_complete', pagesChecked: pageIndex + 1, loadedCount}
    }
  }

  return {
    kind: 'verification_incomplete',
    pagesChecked: maxPages,
    loadedCount,
    reason: 'directory_truncated',
  }
}

export function validHTTPSOrigin(value:string):boolean {
  try {
    const parsed=new URL(value)
    return parsed.protocol==='https:'&&parsed.pathname==='/'&&!parsed.search&&!parsed.hash&&!parsed.username&&!parsed.password
  } catch {return false}
}

export function validAgentImageRepository(value:string):boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._:/-]*$/.test(value.trim())&&!value.includes('..')
}

export function validAgentImageDigest(value:string):boolean {
  return /^sha256:[0-9a-f]{64}$/i.test(value.trim())
}

export function validKubernetesSecretName(value:string):boolean {
  return value===''||(/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(value)&&value.length<=253&&!value.includes('..'))
}

function shellQuote(value:string):string {return "'"+value.replaceAll("'","'\\''")+"'"}

export function buildInstallCommand(input:InstallCommandInput):string {
  const target=input.target
  const method=input.method
  const endpoint=shellQuote(input.hubURL.trim())
  const repository=input.repository.trim()
  const digest=input.digest.trim()
  const caName=(input.caSecretName||'').trim()
  const pullName=(input.imagePullSecretName||'').trim()
  const chartAsset='$'+'{KORDEX_AGENT_CHART}'
  const kustomizeAsset='$'+'{KORDEX_KUSTOMIZE_BUNDLE}'
  const lines=[
    method==='helm'
      ? '# Set this to the verified, versioned Helm chart downloaded from the Community release.'
      : '# Set this to the verified, versioned Kustomize installer downloaded from the Community release.',
    method==='helm'
      ? 'export KORDEX_AGENT_CHART="${KORDEX_AGENT_CHART:-/path/to/downloaded/kordex-agent-<version>.tgz}"'
      : 'export KORDEX_KUSTOMIZE_BUNDLE="${KORDEX_KUSTOMIZE_BUNDLE:-/path/to/downloaded/kustomize-community-<version>.tar.gz}"',
    '# Store the one-time token in a protected file; it is not placed in manifest or Helm values.',
    '(',
    'set -euo pipefail',
    'umask 077',
    method==='helm'?'test -f "'+chartAsset+'"':'test -f "'+kustomizeAsset+'"',
    'TOKEN_FILE="$(mktemp)"',
    "trap 'rm -f \"$TOKEN_FILE\"' EXIT",
    "read -r -s -p 'Enrollment token: ' KORDEX_TOKEN; printf '\\n'",
    "printf '%s' \"$KORDEX_TOKEN\" > \"$TOKEN_FILE\"",
    'unset KORDEX_TOKEN',
    'kubectl create namespace kordex-system --dry-run=client -o yaml | kubectl apply -f -',
    'kubectl -n kordex-system create secret generic kordex-enrollment --from-file=token="$TOKEN_FILE" --dry-run=client -o yaml | kubectl apply -f -',
    'rm -f "$TOKEN_FILE"',
    'trap - EXIT',
  ]
  if(method==='helm'){
    const flags=[
      'helm upgrade --install kordex-agent "'+chartAsset+'"',
      '--namespace kordex-system',
      '--set controlPlaneURL='+endpoint,
      '--set clusterID='+target.id,
      '--set enrollmentSecretName=kordex-enrollment',
      '--set maintenance.enabled=false',
    ]
    if(caName)flags.push('--set caSecretName='+shellQuote(caName))
    if(pullName)flags.push('--set imagePullSecrets[0].name='+shellQuote(pullName))
    if(input.logsEnabled)flags.push('--set logs.enabled=true')
    flags.push('--set image.repository='+shellQuote(repository))
    flags.push('--set-string image.digest='+shellQuote(digest))
    lines.push(flags.join(' '))
    lines.push(')')
    return lines.join('\n')
  }

  lines.push(
    'KORDEX_WORKDIR="$(mktemp -d)"',
    "trap 'rm -rf \"$KORDEX_WORKDIR\"' EXIT",
    'tar -xzf "'+kustomizeAsset+'" -C "$KORDEX_WORKDIR"',
    'KORDEX_AGENT_SOURCE="$KORDEX_WORKDIR/kustomize"',
    'KORDEX_AGENT_WORKDIR="$KORDEX_WORKDIR/agent"',
    'mkdir -p "$KORDEX_AGENT_WORKDIR/components" "$KORDEX_AGENT_WORKDIR/overlays/observe"',
    'cp -a "$KORDEX_AGENT_SOURCE/components/agent" "$KORDEX_AGENT_WORKDIR/components/"',
    'cp "$KORDEX_AGENT_SOURCE/overlays/observe/namespace.yaml" "$KORDEX_AGENT_WORKDIR/overlays/observe/namespace.yaml"',
    'cd "$KORDEX_AGENT_WORKDIR/overlays/observe"',
    "cat > agent-settings.patch.yaml <<'KORDEX_SETTINGS'",
    'apiVersion: v1',
    'kind: ConfigMap',
    'metadata:',
    '  name: kordex-agent-settings',
    '  namespace: kordex-system',
    'data:',
    '  clusterID: '+JSON.stringify(target.id),
    '  controlPlaneURL: '+JSON.stringify(input.hubURL.trim()),
    '  maintenanceEnabled: "false"',
    '  gatewayAuthRequired: "false"',
    'KORDEX_SETTINGS',
  )
  if(pullName)lines.push(
    "cat > agent-pull-secret.patch.yaml <<'KORDEX_PULL_SECRET'",
    'apiVersion: apps/v1','kind: Deployment','metadata:','  name: kordex-agent','  namespace: kordex-system',
    'spec:','  template:','    spec:','      imagePullSecrets:','        - name: '+pullName,'KORDEX_PULL_SECRET',
  )
  if(caName){
    lines.push('cp -a "$KORDEX_AGENT_SOURCE/components/private-management-ca" "$KORDEX_AGENT_WORKDIR/components/"')
    lines.push(
      "cat > ca-secret.patch.yaml <<'KORDEX_CA_SECRET'",
      'apiVersion: apps/v1','kind: Deployment','metadata:','  name: kordex-agent','  namespace: kordex-system',
      'spec:','  template:','    spec:','      volumes:','        - name: management-ca','          secret:',
      '            secretName: '+caName,'KORDEX_CA_SECRET',
    )
  }
  const components=['  - ../../components/agent']
  if(caName)components.push('  - ../../components/private-management-ca')
  const patches=['  - path: agent-settings.patch.yaml']
  if(pullName)patches.push('  - path: agent-pull-secret.patch.yaml')
  if(caName)patches.push('  - path: ca-secret.patch.yaml')
  if(input.logsEnabled)patches.push(
    '  - target:',
    '      group: rbac.authorization.k8s.io',
    '      version: v1',
    '      kind: ClusterRole',
    '      name: kordex-agent',
    '    patch: |-','      - op: add','        path: /rules/-','        value:','          apiGroups: [""]','          resources: [pods, pods/log]','          verbs: [get]',
  )
  lines.push(
    "cat > kustomization.yaml <<'KORDEX_KUSTOMIZATION'",
    'apiVersion: kustomize.config.k8s.io/v1beta1',
    'kind: Kustomization',
    'namespace: kordex-system',
    'resources:','  - namespace.yaml','components:',...components,
    'images:','  - name: kordex/agent','    newName: '+repository,'    digest: '+digest,
    'patches:',...patches,
    'KORDEX_KUSTOMIZATION',
    // The identity Secret intentionally contains no payload in the release
    // manifest. Seed its public empty-state CAS marker before starting the
    // agent so its first reconciliation does not fail closed indefinitely.
    'kubectl apply -f namespace.yaml',
    'kubectl apply -f "$KORDEX_AGENT_SOURCE/components/agent/identity.yaml"',
    'KORDEX_CONTEXT="$(kubectl config current-context)"',
    'python3 "$KORDEX_AGENT_SOURCE/tools/seed_agent_identity_secret.py" --context "$KORDEX_CONTEXT" --namespace kordex-system --name kordex-agent-identity',
    'kubectl apply -k .',')',
  )
  return lines.join('\n')
}
