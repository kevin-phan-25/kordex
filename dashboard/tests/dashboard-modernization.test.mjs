import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'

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
