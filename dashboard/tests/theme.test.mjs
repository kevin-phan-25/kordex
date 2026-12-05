import test from 'node:test'
import assert from 'node:assert/strict'
import {nextThemePreference, readThemePreference} from '../src/lib/theme.ts'

test('theme preference is validated and defaults to the operating system', () => {
  assert.equal(readThemePreference(undefined), 'system')
  assert.equal(readThemePreference('invalid'), 'system')
  assert.equal(readThemePreference('dark'), 'dark')
  assert.equal(readThemePreference('light'), 'light')
})

test('theme control cycles through system, dark, and light preferences', () => {
  assert.equal(nextThemePreference('system'), 'dark')
  assert.equal(nextThemePreference('dark'), 'light')
  assert.equal(nextThemePreference('light'), 'system')
})
