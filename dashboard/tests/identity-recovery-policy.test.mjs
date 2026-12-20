import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {test} from 'node:test'

const component=readFileSync(new URL('../src/components/identity-recovery-workflow.tsx',import.meta.url),'utf8')
const proxy=readFileSync(new URL('../src/lib/proxy.ts',import.meta.url),'utf8')

test('recovery policy changes use the existing audited organization API and compare-and-set mode',()=>{
  assert.match(component,/fetch\('\/api\/kordex\/recovery-policy',\{method:'PUT'/)
  assert.match(component,/expectedMode:recoveryPolicy\.mode,mode:nextMode,reason:policyReason\.trim\(\)/)
  assert.match(component,/payload\.auditRecorded!==true/)
  assert.match(component,/x-kordex-expected-organization/)
  assert.match(proxy,/\[\/\^\(memberships\|concurrency-policy\|recovery-policy\)\$\/, \['GET', 'PUT'\]\]/)
})

test('only an administrator can change the profile and enterprise two-person policy stays locked',()=>{
  assert.match(component,/role!=='administrator'/)
  assert.match(component,/recoveryPolicy\.enterpriseTwoPersonEnforced/)
  assert.match(component,/I confirm this is a personal or development organization/)
  assert.match(component,/different administrator for recovery approval again/)
})

test('strong step-up, fresh independent evidence, and local Operator authority remain explicit',()=>{
  assert.match(component,/recent_strong_authentication_required/)
  assert.match(component,/\/api\/auth\/login\?step_up=1/)
  assert.match(component,/factor already enrolled there \(for example, your existing OTP\)/)
  assert.match(component,/KORDEX does not enroll or reset authentication factors here/)
  assert.match(component,/You will return to this recovery page with the renewed Dashboard session/)
  assert.match(component,/independent cluster evidence/)
  assert.match(component,/The local Operator still decides whether Lease transfer is safe/)
  assert.doesNotMatch(component,/localStorage|sessionStorage/)
})

test('every recovery step-up link opens a protected tab so the original workflow state is retained',()=>{
  const links=[...component.matchAll(/<a\b[^>]*href={stepUpHref}[^>]*>/g)].map(match=>match[0])
  assert.ok(links.length>=3)
  for(const link of links){
    assert.match(link,/target="_blank"/)
    assert.match(link,/rel="noopener noreferrer"/)
  }
})

test('server recovery state is keyed to the route instead of copied into client state by effects',()=>{
  const page=readFileSync(new URL('../src/app/recovery/identity/page.tsx',import.meta.url),'utf8')
  assert.match(page,/<IdentityRecoveryWorkflow key=\{/)
  assert.doesNotMatch(component,/useEffect\(\(\)=>\{\s*if\(initialReview\)setReview\(initialReview\)/)
  assert.doesNotMatch(component,/useEffect\(\(\)=>\{\s*if\(initialError\)setError\(initialError\)/)
})

test('evidence freshness uses a React-managed clock and expires while the page stays open',()=>{
  assert.match(component,/requestAnimationFrame\(\(\)=>setNow\(Date\.now\(\)\)\)/)
  assert.match(component,/setInterval\(\(\)=>setNow\(Date\.now\(\)\),15_000\)/)
  assert.match(component,/now-evidenceObservedAt<=5\*60\*1000/)
  assert.doesNotMatch(component,/Date\.now\(\)-evidenceObservedAt/)
})

test('API correlation values are identified as trace IDs, not recovery request IDs',()=>{
  assert.match(component,/API trace ID:/)
  assert.doesNotMatch(component,/Request reference: \$\{id\}/)
})
