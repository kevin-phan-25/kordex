import assert from 'node:assert/strict'
import test from 'node:test'
import {readFileSync} from 'node:fs'
import path from 'node:path'

const viewSrc = readFileSync(path.resolve('src/lib/maintenance-readiness-view.ts'), 'utf8')
const statusSrc = readFileSync(path.resolve('src/components/status.tsx'), 'utf8')

test('status tones never map Unknown or Unsupported to green', () => {
  assert.match(statusSrc, /eligible:'green'/)
  assert.match(statusSrc, /conditional:'amber'/)
  assert.match(statusSrc, /blocked:'red'/)
  assert.match(statusSrc, /unknown:'gray'/)
  assert.match(statusSrc, /unsupported:'gray'/)
  assert.doesNotMatch(statusSrc, /unknown:'green'/)
  assert.doesNotMatch(statusSrc, /unsupported:'green'/)
})

test('readiness view helper preserves fail-closed Unknown/Unsupported tone mapping', () => {
  assert.match(viewSrc, /case 'Eligible':\s+return 'green'/)
  assert.match(viewSrc, /case 'Conditional':\s+return 'amber'/)
  assert.match(viewSrc, /case 'Blocked':\s+return 'red'/)
  assert.match(viewSrc, /case 'Unknown':\s+case 'Unsupported':\s+default:\s+return 'gray'/)
})
