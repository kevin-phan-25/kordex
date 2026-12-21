import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {test} from 'node:test'

const component = readFileSync(new URL('../src/components/hub-transfer-workflow.tsx', import.meta.url), 'utf8')
const cli = readFileSync(new URL('../../scripts/kordex_recover_cluster.py', import.meta.url), 'utf8')

test('transfer UI reads the existing recovery-governance profile and only enables self-approval for an explicitly permitted single-owner snapshot', () => {
  assert.match(component, /recovery-policy`, 'GET'/)
  assert.match(component, /governance\?\.mode === 'single_owner'/)
  assert.match(component, /!governance\.enterpriseTwoPersonEnforced/)
  assert.match(component, /transfer\?\.approvalPolicy === 'single_owner'/)
  assert.match(component, /sameInitiator && !maySelfApprove/)
  assert.match(component, /fresh recovery MFA/)
  assert.match(component, /local Operator must still independently consent/)
})

test('transfer CLI exposes explicit governance, source release, package export/import, and destination authorization steps', () => {
  for (const command of ['policy-get', 'policy-set', 'initiate', 'approve-source', 'export-package', 'import', 'authorize-destination']) {
    assert.ok(cli.includes(`add_parser("${command}"`), `CLI command ${command} is missing`)
  }
  assert.match(cli, /enterpriseTwoPersonEnforced/)
  assert.match(cli, /O_NOFOLLOW/)
  assert.match(cli, /Transfer package .*mode 0600/)
  assert.match(cli, /ssl\.create_default_context\(cafile=str\(ca_cert\)\)/)
  assert.doesNotMatch(cli, /CERT_NONE|_create_unverified_context|verify=False/)
})
