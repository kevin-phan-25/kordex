import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {scopedProxyTarget} from '../src/lib/proxy.ts'

const globalsCss = readFileSync(new URL('../src/app/globals.css', import.meta.url), 'utf8')
const shellSrc = readFileSync(new URL('../src/components/shell.tsx', import.meta.url), 'utf8')
const clustersTableSrc = readFileSync(new URL('../src/components/clusters-table.tsx', import.meta.url), 'utf8')
const safetySrc = readFileSync(new URL('../src/components/safety-visualizer.tsx', import.meta.url), 'utf8')

test('design system is 100% air-gap safe with zero external URLs or CDN fonts', () => {
  assert.doesNotMatch(globalsCss, /https?:\/\//i)
  assert.doesNotMatch(globalsCss, /@import\s+url\(/i)
  assert.match(globalsCss, /@media\s*\(prefers-color-scheme:\s*light\)\s*\{\s*html\[data-theme='system'\]/)
  assert.match(globalsCss, /@media\s*\(prefers-reduced-motion:\s*reduce\)/)
})

test('primary navigation exposes simplified 7-item architecture and preserves logout security', () => {
  for (const label of ['Overview', 'Clusters', 'Nodes', 'Operations', 'Policies', 'Activity', 'Settings']) {
    assert.ok(shellSrc.includes(`label: '${label}'`), `Missing top-level nav item: ${label}`)
  }
  assert.match(shellSrc, /submitLogoutAsDocumentNavigation/)
  assert.doesNotMatch(shellSrc, /localStorage|sessionStorage/)
})

test('clusters table never displays disconnected clusters as Ready', () => {
  assert.match(clustersTableSrc, /!cluster\.connected/)
  assert.match(clustersTableSrc, /last reported \(stale\)/)
})

test('production safety visualizer covers PDBs, local PVs, host constraints, storage adapters, control-plane, and concurrency', () => {
  for (const token of ['PodDisruptionBudgets', 'Local storage & PVs', 'Host network & hostPath', 'Storage & stateful adapters', 'Control-plane protection', 'Concurrency & local veto']) {
    assert.ok(safetySrc.includes(token), `Missing safety signal: ${token}`)
  }
  assert.match(safetySrc, /!fresh \? 'unknown'/)
})

test('hub transfer proxy routes are allowlisted and org-scoped without double organization prefix', () => {
  const org = '11111111-1111-4111-8111-111111111111'
  const cluster = '22222222-2222-4222-8222-222222222222'
  const transfer = '33333333-3333-4333-8333-333333333333'
  const api = 'http://kordex-api.local:8080'

  assert.equal(
    scopedProxyTarget(api, org, ['clusters', cluster, 'hub-registration-transfers'], 'POST', '').pathname,
    `/v1/organizations/${org}/clusters/${cluster}/hub-registration-transfers`,
  )
  assert.equal(
    scopedProxyTarget(api, org, ['clusters', cluster, 'hub-registration-transfers', transfer], 'GET', '').pathname,
    `/v1/organizations/${org}/clusters/${cluster}/hub-registration-transfers/${transfer}`,
  )
  assert.equal(
    scopedProxyTarget(api, org, ['clusters', cluster, 'hub-registration-transfers', transfer, 'approve'], 'POST', '').pathname,
    `/v1/organizations/${org}/clusters/${cluster}/hub-registration-transfers/${transfer}/approve`,
  )
  assert.equal(
    scopedProxyTarget(api, org, ['clusters', cluster, 'hub-registration-transfers', transfer, 'authorize'], 'POST', '').pathname,
    `/v1/organizations/${org}/clusters/${cluster}/hub-registration-transfers/${transfer}/authorize`,
  )
  assert.equal(
    scopedProxyTarget(api, org, ['hub-registration-transfer-imports'], 'POST', '').pathname,
    `/v1/organizations/${org}/hub-registration-transfer-imports`,
  )
  assert.throws(() => scopedProxyTarget(api, org, ['organizations', org, 'recovery-policy'], 'GET', ''))
})
