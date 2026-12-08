import test from 'node:test'
import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import {buildInstallCommand,validAgentImageDigest,validAgentImageRepository,validHTTPSOrigin,validKubernetesSecretName} from '../src/lib/connect-cluster.ts'

const target={id:'4edf75bf-2f03-4078-88d1-be4914798c6a'}
const sample={target,method:'helm',hubURL:'https://hub.example.test',repository:'registry.example.test/kordex/agent',digest:`sha256:${'a'.repeat(64)}`}

test('cluster onboarding requires a reachable HTTPS origin and immutable agent image',()=>{
  assert.equal(validHTTPSOrigin(sample.hubURL),true)
  assert.equal(validHTTPSOrigin('http://hub.example.test'),false)
  assert.equal(validHTTPSOrigin('https://hub.example.test/api?token=x'),false)
  assert.equal(validAgentImageRepository(sample.repository),true)
  assert.equal(validAgentImageRepository('registry.example.test/agent;touch /tmp/pwned'),false)
  assert.equal(validAgentImageDigest(sample.digest),true)
  assert.equal(validAgentImageDigest('latest'),false)
  assert.equal(validKubernetesSecretName('registry-auth'),true)
  assert.equal(validKubernetesSecretName('Bad Name'),false)
})

test('Helm onboarding keeps the token out of release values and pins the image',()=>{
  const command=buildInstallCommand(sample)
  assert.match(command,/read -r -s/)
  assert.match(command,/--from-file=token=/)
  assert.doesNotMatch(command,/--set[^\n]*token=/i)
  assert.match(command,/export KORDEX_AGENT_CHART="\$\{KORDEX_AGENT_CHART:-\/path\/to\/downloaded\/kordex-agent-<version>\.tgz\}"/)
  assert.match(command,/test -f "\$\{KORDEX_AGENT_CHART\}"/)
  assert.match(command,/helm upgrade --install kordex-agent "\$\{KORDEX_AGENT_CHART\}"/)
  assert.doesNotMatch(command,/KORDEX_SOURCE|source-checkout|deployments\/helm/)
  assert.match(command,/image\.digest/)
  assert.match(command,/maintenance=false|maintenanceEnabled: "false"|maintenance\.enabled=false/)
  assert.match(command,/https:\/\/hub\.example\.test/)
  assert.match(command,/maintenance\.enabled=false/)
  const syntax=spawnSync('bash',['-n'],{input:command,encoding:'utf8'})
  assert.equal(syntax.status,0,syntax.stderr)
  const assetLine=command.split('\n').find(line=>line.startsWith('export KORDEX_AGENT_CHART='))
  const preserved=spawnSync('bash',['-c',`${assetLine}; printf '%s' "$KORDEX_AGENT_CHART"`],{encoding:'utf8',env:{...process.env,KORDEX_AGENT_CHART:'/tmp/customer-agent.tgz'}})
  assert.equal(preserved.stdout,'/tmp/customer-agent.tgz')
  assert.doesNotMatch(command,/logs\.enabled=true/)
})

test('Helm pod-log permission is explicit opt-in and does not enable maintenance',()=>{
  const command=buildInstallCommand({...sample,logsEnabled:true})
  assert.match(command,/--set logs\.enabled=true/)
  assert.match(command,/--set maintenance\.enabled=false/)
})

test('Kustomize onboarding uses the agent-only observe overlay and leaves mutation disabled',()=>{
  const command=buildInstallCommand({...sample,method:'kustomize'})
  assert.match(command,/export KORDEX_KUSTOMIZE_BUNDLE="\$\{KORDEX_KUSTOMIZE_BUNDLE:-\/path\/to\/downloaded\/kustomize-community-<version>\.tar\.gz\}"/)
  assert.match(command,/tar -xzf "\$\{KORDEX_KUSTOMIZE_BUNDLE\}"/)
  assert.match(command,/KORDEX_AGENT_SOURCE="\$KORDEX_WORKDIR\/kustomize"/)
  assert.match(command,/overlays\/observe/)
  assert.match(command,/components\/agent/)
  assert.match(command,/components\/agent\/identity\.yaml/)
  assert.match(command,/tools\/seed_agent_identity_secret\.py/)
  assert.match(command,/KORDEX_CONTEXT="\$\(kubectl config current-context\)"/)
  assert.ok(command.indexOf('seed_agent_identity_secret.py')<command.indexOf('kubectl apply -k .'))
  assert.match(command,/maintenanceEnabled: "false"/)
  assert.match(command,/newName: registry\.example\.test\/kordex\/agent/)
  assert.match(command,/digest: sha256:/)
  assert.doesNotMatch(command,/kordex-operator/)
  assert.match(command,/--from-file=token=/)
  assert.doesNotMatch(command,/enrollmentToken.*(?:values|kustomization)/i)
  assert.doesNotMatch(command,/KORDEX_SOURCE|source-checkout|deployments\/kustomize/)
  const syntax=spawnSync('bash',['-n'],{input:command,encoding:'utf8'})
  assert.equal(syntax.status,0,syntax.stderr)
  const assetLine=command.split('\n').find(line=>line.startsWith('export KORDEX_KUSTOMIZE_BUNDLE='))
  const preserved=spawnSync('bash',['-c',`${assetLine}; printf '%s' "$KORDEX_KUSTOMIZE_BUNDLE"`],{encoding:'utf8',env:{...process.env,KORDEX_KUSTOMIZE_BUNDLE:'/tmp/customer-community.tar.gz'}})
  assert.equal(preserved.stdout,'/tmp/customer-community.tar.gz')
  assert.doesNotMatch(command,/pods\/log/)
})

test('Kustomize pod-log permission is an explicit bounded read-only opt-in',()=>{
  const command=buildInstallCommand({...sample,method:'kustomize',logsEnabled:true})
  assert.match(command,/resources: \[pods, pods\/log\]/)
  assert.match(command,/verbs: \[get\]/)
  assert.match(command,/maintenanceEnabled: "false"/)
  assert.doesNotMatch(command,/pods\/(?:exec|attach)|kordex-operator/)
  const syntax=spawnSync('bash',['-n'],{input:command,encoding:'utf8'})
  assert.equal(syntax.status,0,syntax.stderr)
})

test('private registry and CA options reference existing Secrets by name only',()=>{
  const command=buildInstallCommand({...sample,method:'kustomize',caSecretName:'kordex-management-ca',imagePullSecretName:'registry-auth'})
  assert.match(command,/private-management-ca/)
  assert.match(command,/agent-pull-secret\.patch\.yaml/)
  assert.match(command,/name: registry-auth/)
  assert.doesNotMatch(command,/password|clientSecret|username:/i)
  const syntax=spawnSync('bash',['-n'],{input:command,encoding:'utf8'})
  assert.equal(syntax.status,0,syntax.stderr)
})
